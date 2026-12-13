# Collect one trusted single-thread application invocation against an installed Ruby gem.
require 'digest'
require 'fileutils'
require 'json'
require 'pathname'
require 'rubygems/package'
require 'tmpdir'

def resolve_symbol(event)
  owner = event.defined_class
  return "#{owner.attached_object.name}.#{event.method_id}" if owner.singleton_class? && owner.attached_object.is_a?(Module)
  "#{owner.name}##{event.method_id}" if owner.name
end

def verify_install(package, installed, archive_root)
  source = Pathname.new(installed.full_gem_path).realpath
  package.extract_files(archive_root)
  verified = {}
  package.contents.each do |file|
    archived = Pathname.new(archive_root).join(file)
    next if archived.directory?
    deployed = source.join(file).realpath
    raise "unexpected file outside installed gem: #{file}" unless deployed.to_s.start_with?(source.to_s + '/')
    raise "installed gem differs from archive: #{file}" unless FileUtils.compare_file(archived, deployed)
    verified[deployed.to_s] = file
  end
  verified
end

invocation = [RbConfig.ruby, File.expand_path(__FILE__), *ARGV]
abort 'usage: runtime_ruby.rb APP GEM OWNER#method OUTPUT [ARG ...]' if ARGV.size < 4
app, archive, symbol, output = ARGV.shift(4)
app = File.realpath(app)
archive = File.realpath(archive)
application_digest = Digest::SHA256.file(app).hexdigest
library_digest = Digest::SHA256.file(archive).hexdigest
package = Gem::Package.new(archive)
package.verify
spec = package.spec
raise 'unsupported package coordinates' unless /\A[a-zA-Z0-9_.-]+\z/.match?(spec.name) && /\A[a-zA-Z0-9.]+\z/.match?(spec.version.to_s)
raise 'symbol requires Owner#method or Owner.method' unless /\A[A-Z]\w*(?:::[A-Z]\w*)*[.#][a-zA-Z_]\w*[?!=]?\z/.match?(symbol)
installed = Gem::Specification.find_all_by_name(spec.name, "= #{spec.version}").select { |s| s.platform == spec.platform }
raise 'exact installed gem absent or ambiguous' unless installed.one?
root = File.basename(app) + ':<main>'
events = []
path = []
supported = RUBY_ENGINE == 'ruby' && spec.extensions.empty? && spec.platform == Gem::Platform::RUBY
if supported
  Dir.mktmpdir('ase-ruby-content') do |work|
    verified = verify_install(package, installed.first, work)
    installed.first.activate
    current_thread = Thread.current
    trace = TracePoint.new(:call) do |event|
      next unless Thread.current == current_thread && path.empty?
      next unless resolve_symbol(event) == symbol && verified.key?(File.expand_path(event.path))
      frames = caller_locations(1)
      index = frames.rindex { |f| f.absolute_path == app && f.base_label == '<top (required)>' }
      next unless index
      events = frames.take(index + 1).reverse.map { |f| {file: f.absolute_path || f.path, line: f.lineno, label: f.base_label} }
      path = [root, *events[1...-1].map { |f| "#{File.basename(f[:file])}:#{f[:label]}" }, symbol]
    end
    trace.enable { load app }
    verify_install(package, installed.first, work)
  end
end
raise 'artifact changed during observation' unless Digest::SHA256.file(app).hexdigest == application_digest && Digest::SHA256.file(archive).hexdigest == library_digest
FileUtils.mkdir_p(output)
raw = JSON.generate({event: 'call', stack: events})
File.binwrite(File.join(output, 'raw.json'), raw)
observation = {provider: 'ruby-tracepoint', provider_version: RUBY_VERSION, invocation: invocation,
               entrypoint: root, symbol: symbol, status: path.empty? ? (supported ? 'unknown' : 'unsupported') : 'observed',
               path: path, scope: 'single trusted application invocation, main thread, pure Ruby installed gem',
               report_sha256: Digest::SHA256.hexdigest(raw), application_sha256: application_digest,
               library_sha256: library_digest, purl: "pkg:gem/#{spec.name}@#{spec.version}"}
File.write(File.join(output, 'report.json'), JSON.pretty_generate(observation) + "\n")
