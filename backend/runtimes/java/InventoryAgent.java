import java.io.OutputStream;
import java.lang.instrument.Instrumentation;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import java.util.TreeMap;
import java.util.UUID;
import java.util.jar.JarFile;

/** Cooperative JDK 17 agent. Only file-backed JARs with loaded classes qualify. */
public final class InventoryAgent {
    private static final String INSTANCE = UUID.randomUUID().toString().replace("-", "")
            + UUID.randomUUID().toString().replace("-", "");

    private static String quote(String s) {
        if (s == null) return "null";
        StringBuilder result = new StringBuilder("\"");
        for (char ch : s.toCharArray()) {
            if (ch == '"' || ch == '\\' || ch < 32) result.append(String.format("\\u%04x", (int) ch));
            else result.append(ch);
        }
        return result.append('"').toString();
    }

    private static String record(Path file) throws Exception {
        String name = file.getFileName().toString();
        String version = null;
        try (JarFile jar = new JarFile(file.toFile())) {
            if (jar.getManifest() != null)
                version = jar.getManifest().getMainAttributes().getValue("Implementation-Version");
        }
        MessageDigest hash = MessageDigest.getInstance("SHA-256");
        try (var stream = new DigestInputStream(Files.newInputStream(file), hash)) {
            stream.transferTo(OutputStream.nullOutputStream());
        }
        return "{\"name\":" + quote(name) + ",\"version\":" + quote(version)
                + ",\"files\":[{\"file\":" + quote(name) + ",\"hash_checked\":false,\"sha256\":\""
                + HexFormat.of().formatHex(hash.digest()) + "\"}]}";
    }

    private static void capture(Instrumentation runtime, Path directory) {
        try {
            var jars = new TreeMap<Path, String>();
            var self = InventoryAgent.class.getProtectionDomain().getCodeSource();
            for (Class<?> type : runtime.getAllLoadedClasses()) {
                var origin = type.getProtectionDomain().getCodeSource();
                if (origin == null || origin.equals(self) || origin.getLocation() == null
                        || !"file".equals(origin.getLocation().getProtocol())) continue;
                Path file = Path.of(origin.getLocation().toURI());
                if (file.toString().endsWith(".jar") && !jars.containsKey(file)) jars.put(file, record(file));
            }
            var process = ProcessHandle.current();
            String data = "{\"observation\":\"jvm_loaded_classes\",\"target\":{\"system\":"
                    + quote(InetAddress.getLocalHost().getHostName()) + ",\"process\":\"java\",\"pid\":"
                    + process.pid() + ",\"instance_id\":" + quote(INSTANCE)
                    + ",\"container_id\":" + quote(System.getenv("SENTINEL_CONTAINER_ID"))
                    + "},\"context\":{\"pod\":" + quote(System.getenv("SENTINEL_POD"))
                    + ",\"node\":" + quote(System.getenv("SENTINEL_NODE"))
                    + ",\"namespace\":" + quote(System.getenv("SENTINEL_NAMESPACE"))
                    + "},\"acquired_at\":" + quote(Instant.now().toString())
                    + ",\"java_packages\":[" + String.join(",", jars.values()) + "]}";
            Path tmp = Files.createTempFile(directory, "java-", ".tmp");
            Files.writeString(tmp, data);
            Files.move(tmp, directory.resolve(UUID.randomUUID() + ".json"), StandardCopyOption.ATOMIC_MOVE);
        } catch (Exception failure) {
            System.err.println("Inventory capture failed: " + failure.getClass().getSimpleName());
        }
    }

    public static void premain(String destination, Instrumentation runtime) {
        Path directory = Path.of(destination);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> capture(runtime, directory)));
        long period = Long.getLong("sentinel.interval", 0);
        if (period > 0) {
            Thread sampler = new Thread(() -> {
                try {
                    while (true) {
                        Thread.sleep(Math.multiplyExact(period, 1000L));
                        capture(runtime, directory);
                    }
                } catch (InterruptedException stop) {
                    Thread.currentThread().interrupt();
                }
            });
            sampler.setDaemon(true);
            sampler.start();
        }
    }
}
