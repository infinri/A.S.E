# Export two harmless real runtime calls and reject an altered installation.
require 'digest'
require 'fileutils'
require 'json'
require 'open3'
require 'pathname'
require 'rubygems/installer'
require 'rubygems/package'

output = Pathname.new(ARGV.fetch(0)).expand_path
FileUtils.mkdir_p(output / 'lib')
library = 'lib/ase_fixture.rb'
(output / library).write("module AseFixture\n  def self.selected\n    1\n  end\nend\n")
app = output / 'app.rb'
app.write("require 'ase_fixture'\ndef dispatch(arg)\n  arg == 'call' ? AseFixture.selected : 1\nend\ndispatch(ARGV.first)\n")
spec = Gem::Specification.new do |s|
  s.name = 'ase-fixture'
  s.version = '1.0.0'
  s.authors = ['A.S.E. qualification']
  s.summary = 'Harmless runtime fixture'
  s.files = [library]
  s.license = 'MIT'
  s.homepage = 'https://example.org/'
end
Dir.chdir(output) { Gem::Package.build(spec) }
archive = output / spec.file_name
gem_home = (output / 'gems').to_s
installed = Gem::Installer.at(archive.to_s, install_dir: gem_home, ignore_dependencies: true, wrappers: false).install
collector = File.expand_path('runtime_ruby.rb', __dir__)
def invoke(collector, app, archive, output, gem_home, symbol, arg)
  system({'GEM_HOME' => gem_home, 'GEM_PATH' => gem_home}, RbConfig.ruby, collector,
         app.to_s, archive.to_s, symbol, output.to_s, arg)
end
[['call', 'AseFixture.selected', 'observed'], ['unrelated', 'AseFixture.selected', 'unknown'],
 ['unresolved', 'AseFixture#missing', 'unknown']].each do |arg, symbol, status|
  dest = output / arg
  raise 'collector failed' unless invoke(collector, app, archive, dest, gem_home, symbol, arg)
  report = JSON.parse((dest / 'report.json').read)
  raise report.inspect unless report['status'] == status
  raise 'wrong raw digest' unless report['report_sha256'] == Digest::SHA256.file(dest / 'raw.json').hexdigest
  raise 'wrong call path' if status == 'observed' && report['path'] != ['app.rb:<main>', 'app.rb:dispatch', symbol]
end
deployed = Pathname.new(installed.full_gem_path) / library
original = deployed.binread
begin
  deployed.write(original + "\n")
  _, reason, status = Open3.capture3({'GEM_HOME' => gem_home, 'GEM_PATH' => gem_home}, RbConfig.ruby, collector,
                                     app.to_s, archive.to_s, 'AseFixture.selected', (output / 'tampered').to_s, 'call')
  raise 'altered installation accepted' if status.success? || !reason.include?('installed gem differs from archive')
ensure
  deployed.binwrite(original)
end

native = spec.dup
native.platform = Gem::Platform.local
Dir.chdir(output) { Gem::Package.build(native) }
native_archive = output / native.file_name
native_home = (output / 'native-gems').to_s
Gem::Installer.at(native_archive.to_s, install_dir: native_home, ignore_dependencies: true, wrappers: false).install
dest = output / 'unsupported'
raise 'collector failed' unless invoke(collector, app, native_archive, dest, native_home, 'AseFixture.selected', 'call')
raise 'platform-specific gem accepted' unless JSON.parse((dest / 'report.json').read)['status'] == 'unsupported'
