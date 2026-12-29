<?php
(function ($destination, $owner) {
    putenv("SENTINEL_CAPTURE_PATH");
    register_shutdown_function(function () use ($destination, $owner) {
        if (!$destination || getmypid() !== $owner) return;
        $packages = [];
        foreach (get_included_files() as $file) {
            $path = str_replace("\\", "/", $file);
            if (!preg_match('~^(.*/vendor/[^/]+/[^/]+)/(.*)$~', $path, $parts)) continue;
            $root = $parts[1];
            $manifest = dirname($root, 2) . "/composer/installed.json";
            if (!is_file($manifest)) continue;
            $data = json_decode(file_get_contents($manifest), true);
            foreach ($data["packages"] ?? [] as $package) {
                $name = $package["name"];
                if (dirname($root, 2) . "/" . $name !== $root) continue;
                $key = $name . "@" . $package["version"];
                $packages[$key]["name"] = $name;
                $packages[$key]["version"] = $package["version"];
                $packages[$key]["files"][] = ["file" => $parts[2], "sha256" => hash_file("sha256", $file),
                                              "hash_checked" => false];
            }
        }
        $payload = ["target" => ["system" => gethostname(), "process" => basename($_SERVER["SCRIPT_FILENAME"]),
                                 "pid" => $owner], "acquired_at" => gmdate("c"),
                    "observation" => "php_included_files", "runtime_packages" => array_values($packages)];
        $handle = fopen($destination, "x");
        fwrite($handle, json_encode($payload, JSON_THROW_ON_ERROR));
        fclose($handle);
    });
})(getenv("SENTINEL_CAPTURE_PATH"), getmypid());
