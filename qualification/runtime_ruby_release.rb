# Replay the original Rack release pair and compare MRI method coverage to TracePoint.
require 'digest'
require 'fileutils'
require 'json'
require 'open3'
require 'pathname'
require 'rubygems/installer'

releases = {
  '2.2.8' => ['affected', '7b83a1f1304a8f5554c67bc83632d29ecd2ed1daeb88d276b7898533fde22d97'],
  '2.2.8.1' => ['patched', 'a7121de625e86133e0cdd03ff281642a712b628dee86eb8818db42432198b782']
}
advisory = 'GHSA-22f2-v57c-j9cx'
reference = "https://github.com/rack/rack/security/advisories/#{advisory}"
archives, output = ARGV.map { |arg| Pathname.new(arg).expand_path }
abort 'usage: runtime_ruby_release.rb ARCHIVES OUTPUT' unless archives && output
FileUtils.mkdir_p(output)
app = output / 'app.rb'
app.write(<<~RUBY)
  require 'rack/media_type'
  def dispatch(mode)
    raise 'wrong type' if mode == 'call' && Rack::MediaType.type('text/plain; charset=utf-8') != 'text/plain'
  end
  dispatch(ARGV.first)
RUBY
direct = <<~'RUBY'
  require 'coverage'
  require 'json'
  app, source = ARGV.shift(2)
  Coverage.start(methods: true)
  load app
  methods = Coverage.result.fetch(source).fetch(:methods)
  hits = methods.filter_map do |(owner, method, line, _, _, _), count|
    {file: source, line: line, function: method, calls: count} if owner == Rack::MediaType.singleton_class && method == :type
  end
  puts JSON.generate(hits)
RUBY
releases.each do |version, (applicability, digest)|
  archive = archives / "rack-#{version}.gem"
  raise "unexpected bytes for #{archive.basename}" unless Digest::SHA256.file(archive).hexdigest == digest
  release = output / "rack-#{version}"
  gem_home = (release / 'gems').to_s
  installed = Gem::Installer.at(archive.to_s, install_dir: gem_home, ignore_dependencies: true, wrappers: false).install
  source = File.join(installed.full_gem_path, 'lib/rack/media_type.rb')
  environment = {'GEM_HOME' => gem_home, 'GEM_PATH' => gem_home}
  [['call', 'observed'], ['unrelated', 'unknown']].each do |mode, status|
    dest = release / mode
    okay = system(environment, RbConfig.ruby, File.expand_path('runtime_ruby.rb', __dir__),
                  app.to_s, archive.to_s, 'Rack::MediaType.type', dest.to_s, mode)
    raise 'TracePoint failed' unless okay
    profile, exit_status = Open3.capture2(environment, RbConfig.ruby, '-e', direct, app.to_s, source, mode)
    raise 'method coverage failed' unless exit_status.success?
    (dest / 'direct-coverage.json').write(profile)
    observed = JSON.parse((dest / 'report.json').read)
    hits = JSON.parse(profile)
    raise 'inconsistent provider results' unless observed['status'] == status && hits.one? && hits.first['calls'] == (mode == 'call' ? 1 : 0)
    comparison = {advisory: advisory, reference: reference, release: applicability,
                  provider_status: status, direct_calls: hits.first['calls'], gem_sha256: digest}
    (dest / 'comparison.json').write(JSON.pretty_generate(comparison) + "\n")
  end
end
