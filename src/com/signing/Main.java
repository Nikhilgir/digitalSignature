package com.signing;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;

import java.util.Arrays;
import java.util.Locale;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;
import java.io.ByteArrayInputStream;

/**
 * Standalone Java 8 local signing service.
 * Run with -Dsigning.mode=dummy to test without a USB token.
 */
public final class Main {
    private static final String HOST = "127.0.0.1";
    private static final int PORT = 8765;
    private static final int MAX_PDF_BYTES = 50 * 1024 * 1024;
    private static final Semaphore SIGN_LOCK = new Semaphore(1);

    private static final int MAX_ZIP_BYTES = 100 * 1024 * 1024; // 100 MB
    private static final long MAX_TOTAL_PDF_BYTES = 500L * 1024 * 1024; // 500 MB
    private static final int MAX_ZIP_ENTRIES = 2000;

    private Main() { }

    public static void main(String[] args) throws Exception {
        final String config = args.length > 0 ? args[0] : "config/pkcs11.cfg";
        final String mode = System.getProperty("signing.mode", "real");
        final boolean dummyMode = "dummy".equalsIgnoreCase(mode);
        final String allowedOrigin = System.getProperty(
                "signing.allowedOrigin", "https://yourdomain.com");

        final HttpServer server = HttpServer.create(
                new InetSocketAddress(HOST, PORT), 0);

        server.createContext("/health", exchange -> {
            addCors(exchange, allowedOrigin);
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendText(exchange, 405, "GET required");
                return;
            }
            sendText(exchange, 200,
                    "{\"status\":\"running\",\"mode\":\"" + mode + "\"}");
        });

        // Available only in dummy mode. Generates a PDF to test the whole flow.
        server.createContext("/demo/sample.pdf", exchange -> {
            addCors(exchange, allowedOrigin);
            if (!dummyMode) {
                sendText(exchange, 404, "Demo endpoint is available only in dummy mode.");
                return;
            }
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendText(exchange, 405, "GET required");
                return;
            }
            try {
                byte[] sample = PdfSigningService.createSamplePdf();
                exchange.getResponseHeaders().set("Content-Type", "application/pdf");
                exchange.getResponseHeaders().set("Content-Disposition",
                        "attachment; filename=\"dummy-test.pdf\"");
                exchange.sendResponseHeaders(200, sample.length);
                OutputStream out = exchange.getResponseBody();
                out.write(sample);
                out.close();
            } catch (Exception e) {
                e.printStackTrace();
                sendText(exchange, 500, "Could not create sample PDF.");
            } finally {
                exchange.close();
            }
        });

        server.createContext("/pdf/sign", exchange -> {
            addCors(exchange, allowedOrigin);

            if ("OPTIONS".equalsIgnoreCase(exchange.getRequestMethod())) {
                exchange.getResponseHeaders().set("Access-Control-Allow-Methods", "POST, OPTIONS");
                exchange.getResponseHeaders().set("Access-Control-Allow-Headers", "Content-Type, X-PDF-Width, X-PDF-Height, X-PDF-XAxis, X-PDF-YAxis");
                exchange.sendResponseHeaders(204, -1);
                exchange.close();
                return;
            }

            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendText(exchange, 405, "POST required");
                return;
            }

            boolean acquired = false;
            try {
                acquired = SIGN_LOCK.tryAcquire();
                if (!acquired) {
                    sendText(exchange, 409, "A signing operation is already running");
                    return;
                }

                // Read signature position and dimensions
                Headers headers = exchange.getRequestHeaders();
                int width = Integer.parseInt(headers.getFirst("X-PDF-Width"));
                int height = Integer.parseInt(headers.getFirst("X-PDF-Height"));
                int xAxis = Integer.parseInt(headers.getFirst("X-PDF-XAxis"));
                int yAxis = Integer.parseInt(headers.getFirst("X-PDF-YAxis"));

                System.out.println("width: "+width  +", height: "+height+", xAxis:"+xAxis+", yAxis:"+yAxis);

                byte[] pdf = readLimited(exchange.getRequestBody(), MAX_PDF_BYTES);
                if (pdf.length == 0) {
                    sendText(exchange, 400, "Empty PDF request");
                    return;
                }

                TokenManager token = new TokenManager(config);
                try {
                    if (dummyMode) {
                        token.connectDummy();
                    } else {
                        char[] pin = PinPrompt.askForPin();
                        if (pin == null) {
                            sendText(exchange, 400, "Signing cancelled");
                            return;
                        }
                        try {
                            token.connect(pin);
                        } finally {
                            Arrays.fill(pin, '\0');
                        }
                    }

                    byte[] signed = PdfSigningService.signPdf(pdf, token);
                    exchange.getResponseHeaders().set("Content-Type", "application/pdf");
                    exchange.getResponseHeaders().set(
                            "Content-Disposition", "attachment; filename=\"signed.pdf\"");
                    exchange.getResponseHeaders().set("Cache-Control", "no-store");
                    exchange.sendResponseHeaders(200, signed.length);
                    OutputStream out = exchange.getResponseBody();
                    out.write(signed);
                    out.close();
                } finally {
                    token.close();
                }
            } catch (IllegalArgumentException e) {
                sendText(exchange, 400, e.getMessage());
            } catch (Exception e) {
                e.printStackTrace();
                sendText(exchange, 500, "Signing failed. Check local service log.");
            } finally {
                if (acquired) {
                    SIGN_LOCK.release();
                }
                exchange.close();
            }
        });

        server.createContext("/pdf/sign-zip", exchange -> {

            addCors(exchange, allowedOrigin);

            if ("OPTIONS".equalsIgnoreCase(exchange.getRequestMethod())) {

                exchange.getResponseHeaders().set(
                        "Access-Control-Allow-Methods", "POST, OPTIONS");

                exchange.sendResponseHeaders(204, -1);
                exchange.close();
                return;
            }

            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendText(exchange, 405, "POST required");
                return;
            }

            boolean acquired = false;

            try {

                // Prevent simultaneous signing operations
                acquired = SIGN_LOCK.tryAcquire();

                if (!acquired) {
                    sendText(exchange, 409,
                            "A signing operation is already running");
                    return;
                }

                // Read uploaded ZIP
                byte[] zipBytes = readLimited(
                        exchange.getRequestBody(), MAX_ZIP_BYTES);

                if (zipBytes.length == 0) {
                    sendText(exchange, 400, "Empty ZIP request");
                    return;
                }

                // Connect USB token only once
                TokenManager token = new TokenManager(config);

                try {

                    if (dummyMode) {

                        token.connectDummy();

                    } else {

                        char[] pin = PinPrompt.askForPin();

                        if (pin == null) {
                            sendText(exchange, 400, "Signing cancelled");
                            return;
                        }

                        try {
                            token.connect(pin);
                        } finally {
                            Arrays.fill(pin, '\0');
                        }
                    }

                    // Create output ZIP in memory
                    ByteArrayOutputStream zipOutput =
                            new ByteArrayOutputStream();

                    ZipInputStream zis = new ZipInputStream(
                            new ByteArrayInputStream(zipBytes));

                    ZipOutputStream zos = new ZipOutputStream(zipOutput);

                    int signedCount = 0;
                    int entryCount = 0;

                    long totalPdfBytes = 0;

                    try {

                        ZipEntry entry;

                        while ((entry = zis.getNextEntry()) != null) {

                            entryCount++;

                            if (entryCount > MAX_ZIP_ENTRIES) {
                                throw new IllegalArgumentException(
                                        "ZIP contains too many entries");
                            }

                            String fileName = entry.getName();

                            // Skip directories
                            if (entry.isDirectory()) {
                                zis.closeEntry();
                                continue;
                            }

                            // Only process PDF files
                            if (!fileName.toLowerCase(Locale.ROOT)
                                    .endsWith(".pdf")) {

                                zis.closeEntry();
                                continue;
                            }

                            // Read PDF with size protection
                            byte[] pdf = readLimited(zis, MAX_PDF_BYTES);

                            if (pdf.length == 0) {
                                throw new IllegalArgumentException(
                                        "Empty PDF: " + fileName);
                            }

                            totalPdfBytes += pdf.length;

                            if (totalPdfBytes > MAX_TOTAL_PDF_BYTES) {
                                throw new IllegalArgumentException(
                                        "Total extracted PDF size exceeds limit");
                            }

                            System.out.println(
                                    "Signing PDF: " + fileName);

                            // Digitally sign PDF
                            byte[] signedPdf =
                                    PdfSigningService.signPdf(pdf, token);

                            if (signedPdf == null || signedPdf.length == 0) {
                                throw new IllegalArgumentException(
                                        "Signing returned empty PDF: " + fileName);
                            }

                            // Add signed PDF using original filename
                            ZipEntry signedEntry = new ZipEntry(fileName);

                            zos.putNextEntry(signedEntry);
                            zos.write(signedPdf);
                            zos.closeEntry();

                            signedCount++;

                            System.out.println(
                                    "Signed successfully: " + fileName);

                            zis.closeEntry();
                        }

                        if (signedCount == 0) {
                            throw new IllegalArgumentException(
                                    "ZIP does not contain any PDF files");
                        }

                        zos.finish();

                    } finally {

                        try {
                            zis.close();
                        } catch (IOException ignored) {
                        }

                        try {
                            zos.close();
                        } catch (IOException ignored) {
                        }
                    }

                    // Return signed ZIP
                    byte[] resultZip = zipOutput.toByteArray();

                    exchange.getResponseHeaders().set(
                            "Content-Type", "application/zip");

                    exchange.getResponseHeaders().set(
                            "Content-Disposition",
                            "attachment; filename=\"signed_pdfs.zip\"");

                    exchange.getResponseHeaders().set(
                            "Cache-Control", "no-store");

                    exchange.sendResponseHeaders(200, resultZip.length);

                    OutputStream out = exchange.getResponseBody();

                    out.write(resultZip);
                    out.flush();
                    out.close();

                    System.out.println(
                            "Total PDFs signed: " + signedCount);

                } finally {

                    token.close();
                }

            } catch (IllegalArgumentException e) {

                sendText(exchange, 400, e.getMessage());

            } catch (Exception e) {

                e.printStackTrace();

                sendText(exchange, 500,
                        "ZIP signing failed. Check local service log.");

            } finally {

                if (acquired) {
                    SIGN_LOCK.release();
                }

                exchange.close();
            }
        });

        server.setExecutor(Executors.newFixedThreadPool(2));
        server.start();
        System.out.println("Local Signing Service: http://" + HOST + ":" + PORT);
        System.out.println("Mode: " + (dummyMode ? "DUMMY (NO USB TOKEN)" : "REAL ePass2003"));
        System.out.println("Allowed website Origin: " + allowedOrigin);
        if (dummyMode) {
            System.out.println("Demo PDF: http://" + HOST + ":" + PORT + "/demo/sample.pdf");
            System.out.println("WARNING: Dummy certificates are self-signed and NOT trusted identities.");
        }
    }

    private static void addCors(HttpExchange exchange, String allowedOrigin) {
        Headers h = exchange.getResponseHeaders();
        h.set("Access-Control-Allow-Origin", "*");
        h.set("Access-Control-Allow-Headers", "*");
        h.set("Access-Control-Allow-Private-Network", "true");
        h.set("Access-Control-Max-Age", "86400");
        h.set("X-Content-Type-Options", "nosniff");
    }

    private static byte[] readLimited(InputStream in, int max) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int total = 0;
        int n;
        while ((n = in.read(buffer)) != -1) {
            total += n;
            if (total > max) {
                throw new IllegalArgumentException("PDF exceeds maximum size of 50 MB");
            }
            out.write(buffer, 0, n);
        }
        return out.toByteArray();
    }

    private static void sendText(HttpExchange exchange, int status, String message)
            throws IOException {
        byte[] bytes = message.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/plain; charset=UTF-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(status, bytes.length);
        OutputStream out = exchange.getResponseBody();
        out.write(bytes);
        out.close();
        exchange.close();
    }
}
