import java.io.*;
import java.net.*;
import java.util.*;

public class CVEScanner {

    // Mock CVE database (replace with real API integration if needed)
    static Map<String, String> cveDatabase = new HashMap<>();

    static {
        // format: "service:version" -> "CVE ID and Severity"
        cveDatabase.put("Apache:2.4.49", "CVE-2021-41773 (Critical)");
        cveDatabase.put("OpenSSH:8.2", "CVE-2020-14145 (High)");
        cveDatabase.put("nginx:1.18.0", "CVE-2019-20372 (Medium)");
    }

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);

        System.out.println("===== Lightweight CVE Scanner =====");
        System.out.print("Enter target host (IP/domain): ");
        String host = scanner.nextLine();

        System.out.print("Enter port (common: 22, 80, 443): ");
        int port = scanner.nextInt();

        try {
            // Banner grabbing
            String banner = grabBanner(host, port);
            System.out.println("Banner grabbed: " + banner);

            // Detect service and version from banner
            String detected = detectService(banner);
            if (detected != null) {
                System.out.println("Detected: " + detected);

                // Check CVE database
                String cve = cveDatabase.get(detected);
                if (cve != null) {
                    System.out.println("Possible Vulnerability: " + cve);
                } else {
                    System.out.println("No known CVE found for this version.");
                }
            } else {
                System.out.println("Service/version could not be determined.");
            }

        } catch (Exception e) {
            System.out.println("Error scanning target: " + e.getMessage());
        }
    }

    // Banner grabbing using TCP socket
    private static String grabBanner(String host, int port) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, port), 3000);
            socket.setSoTimeout(3000);

            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();

            // Send a simple request for HTTP or SSH banners
            if (port == 80 || port == 443) {
                out.write("HEAD / HTTP/1.0\r\n\r\n".getBytes());
            } else if (port == 22) {
                // SSH banner is sent automatically
            }

            BufferedReader reader = new BufferedReader(new InputStreamReader(in));
            StringBuilder banner = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                banner.append(line).append("\n");
                if (banner.length() > 200) break; // limit banner size
            }
            return banner.toString().trim();

        } catch (Exception e) {
            return "Unable to grab banner: " + e.getMessage();
        }
    }

    // Simple service detection
    private static String detectService(String banner) {
        banner = banner.toLowerCase();

        if (banner.contains("apache")) {
            String version = banner.replaceAll(".*apache/([0-9\\.]+).*", "$1");
            return "Apache:" + version;
        } else if (banner.contains("openssh")) {
            String version = banner.replaceAll(".*openssh_([0-9\\.]+).*", "$1");
            return "OpenSSH:" + version;
        } else if (banner.contains("nginx")) {
            String version = banner.replaceAll(".*nginx/([0-9\\.]+).*", "$1");
            return "nginx:" + version;
        } else {
            return null;
        }
    }
}
