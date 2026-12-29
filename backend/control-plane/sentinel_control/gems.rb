# Collect file-backed RubyGems at normal exit, before importing capture helpers.
destination = ENV.delete("SENTINEL_CAPTURE_PATH")
owner = Process.pid
at_exit do
  if destination && Process.pid == owner && (!$! || ($!.is_a?(SystemExit) && $!.success?))
    features = $LOADED_FEATURES.select { |f| File.file?(f) }.map { |f| File.realpath(f) }
    gems = Gem.loaded_specs.values.dup
    require "digest"
    require "json"
    require "socket"
    require "time"
    packages = gems.filter_map do |spec|
      next unless File.directory?(spec.full_gem_path)
      root = File.realpath(spec.full_gem_path) + "/"
      files = features.select { |f| f.start_with?(root) }.sort.map do |f|
        { file: f.delete_prefix(root), sha256: Digest::SHA256.file(f).hexdigest, hash_checked: false }
      end
      { name: spec.name, version: spec.version.to_s, files: files } unless files.empty?
    end
    payload = { target: { system: Socket.gethostname, process: File.basename($0), pid: owner },
                acquired_at: Time.now.utc.iso8601(6), observation: "ruby_loaded_features",
                runtime_packages: packages }
    File.open(destination, "wx", 0600) { |file| file.write(JSON.generate(payload)) }
  end
end
