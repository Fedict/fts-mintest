package com.bosa.testfps;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.*;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpExchange;

import io.minio.*;
import io.minio.errors.*;

import static com.bosa.testfps.Tools.*;

/**
 * Test/sample code for an FPS service where users (citizens) can sign
 * documents.
 * The flow is as follows:
 * 
 * <pre>
 * - the FPS creates an unsigned doc for a user and uploads it to the BOSA S3 server
 *      optionally, in case of an xml, a corresponding .xslt file can be uploaded
 *      optionally, in case of PDF visible signature, a .psp file can be uploaded
 * - the FPS obtains a token (a string) for this doc from the BOSA DSS server
 remark: this 'token' has nothing to do with OAuth or OpenID
 * - the FPS redirects the user to the BOSA DSS front-end server
 * - after a signed doc is created (and put on the BOSA S3 server), the user does a callback to the FPS
 * - the FPS retreives the signed doc from the BOSA S3 server and deletes the unsigned and signed docs (and xslt, psp)
 * </pre>
 *
 * Documentation: https://github.com/Fedict/fts-documentation
 *
 * S3 info (to upload, download and delete files to/from an S3 server):
 * https://docs.min.io/docs/minio-quickstart-guide.html
 * https://github.com/minio/minio-java/tree/master/examples
 */
public class Main implements HttpHandler {

    static Boolean cleanupTempFiles;

    static String s3UserName;

    static File filesDir;
    static File inFilesDir;
    static File outFilesDir;

    static String sadKeyFile;
    static boolean showSealing;
    static boolean showIDP;

    boolean tokenRemoteSign = true;
    public static boolean oAuthMode = false;

    public static Properties config = new Properties();
    public static Properties secConfig = new Properties();

    // Default profiles
    static String XADES_DEF_PROFILE = "XADES_1";
    static String PADES_DEF_PROFILE = "PADES_1";

    static final String UNSIGNED_DIR = "unsigned";
    static final String SIGNED_DIR = "signed";

    static final String HTML_START = "<!DOCTYPE html>\n<html lang=\"en\">\n  <head>\n    <meta charset=\"utf-8\">\n" +
            "<title>FPS test signing service</title>\n  </head>\n  <body>\n";

    static final String HTML_END = "</body>\n</html>\n";

    // This is defined by the firewall settings, don't change!
    static int S3_PART_SIZE = 5 * 1024 * 1024;

    // System.out.println("Authorization Basic (selor:test123) =" +
    // Base64.getEncoder().encodeToString("selor:test123".getBytes(StandardCharsets.UTF_8)));
    // System.out.println("Authorization Basic (sealing:123456) =" +
    // Base64.getEncoder().encodeToString("sealing:123456".getBytes(StandardCharsets.UTF_8)));
    static final String AUTHORIZATION = "Basic "
            + Base64.getEncoder().encodeToString("sealing:123456".getBytes(StandardCharsets.UTF_8));

    static final Map<String, String> sigProfiles = new HashMap<String, String>();
    static boolean isDocker;

    /** Start of the program */
    public static void main(String[] args) throws Exception {

        Properties properties = System.getProperties();
        System.out.println("************************* System Properties *****************************************");
        properties.forEach((k, v) -> System.out.println(k + ":" + v));

        try (InputStream input = Files.newInputStream(Paths.get("config.txt"))) {
            config.load(input);
        }
        System.out.println("*********************** Application Properties ***************************************");
        config.forEach((k, v) -> System.out.println(k + ":" + v));

        System.out.println("********************************* Go *************************************************");

        try (InputStream input = Files.newInputStream(Paths.get("configSec.txt"))) {
            secConfig.load(input);
        }

        // testSignature();
        // calcPolicyHashes();
        // oauthTest();

        int port = Integer.parseInt(config.getProperty("port"));

        String cleanupTempFilesStr = config.getProperty("cleanupTempFiles");
        cleanupTempFiles = cleanupTempFilesStr == null || Boolean.parseBoolean(cleanupTempFilesStr);

        s3UserName = config.getProperty("s3UserName");

        sadKeyFile = config.getProperty("sadKeyFile");

        filesDir = new File(config.getProperty("fileDir"));
        inFilesDir = new File(filesDir, UNSIGNED_DIR);
        String tmp = config.getProperty("outFileDir");
        outFilesDir = (null == tmp) ? new File(filesDir, SIGNED_DIR) : new File(tmp);

        showSealing = "true".equals(config.getProperty("showSealing"));
        showIDP = "true".equals(config.getProperty("showIDP"));

        String xadesProfile = config.getProperty("xadesProfile");
        sigProfiles.put("application/xml", (null == xadesProfile) ? XADES_DEF_PROFILE : xadesProfile);

        String padesProfile = config.getProperty("padesProfile");
        sigProfiles.put("application/pdf", (null == padesProfile) ? PADES_DEF_PROFILE : padesProfile);

        // Start the HTTP server
        startService(port);
    }

    private static String getConfigValue(String name, String def) {
        String value = config.getProperty(name);
        return value == null ? def : value;
    }

    /**
     * Start the HTTP server, incomming request will go to the handle() method below
     */
    public static void startService(int port) throws Exception {
        HttpServer server = HttpServer.create();
        server.bind(new InetSocketAddress(port), 10);
        server.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());
        server.createContext("/", new Main());
        server.start();

        System.out.println("Service started - press Ctrl-C to stop\n");
        System.out.println("Surf with your browser to http://localhost:" + port);
    }

    /**
     * We handle 3 endpoints:
     * 
     * <pre>
     *  - the home page, where the user starts the signature process
     *  - /sign, where
     *      - the unsigned doc is uploaded to the S3,
     - a getToken is done and
     - the user is redirected to the BOSA DSS front-endpoint
     *  - /callback, where we are notified that the signature process is done (or failed/aborted)
     *        and we download the signed doc and then delete the unsigned/signed docs
     * </pre>
     */
    public void handle(HttpExchange httpExch) throws IOException {
        try {
            String uri = httpExch.getRequestURI().toString(); // e.g. /sign?name=test.xml
            uri = URLDecoder.decode(uri, StandardCharsets.UTF_8);
            System.out.println("\nURI: " + uri);

            // Parse the query parameters
            int idx = uri.indexOf("?");
            Map<String, String> queryParams = new HashMap<>();
            if (idx >= 0) {
                for (String qp : uri.substring(idx + 1).split("&")) {
                    int pos = qp.indexOf('=');
                    if (pos < 0)
                        queryParams.put(qp.substring(0, qp.length()), "");
                    else
                        queryParams.put(qp.substring(0, pos), qp.substring(pos + 1, qp.length()));
                }
            }

            if (uri.startsWith("/callback?")) {
                handleCallback(httpExch, queryParams);
            } else if (uri.startsWith("/swagger")) {
                handleSwagger(queryParams, httpExch);
            } else if (uri.startsWith("/hook")) {
                handleHook(httpExch);
            } else if (uri.startsWith("/getFileList")) {
                getFileList(httpExch);
            } else if (uri.startsWith("/validate_jump")) {
                validate(httpExch, queryParams);
            } else if (uri.startsWith("/sign?json=")) {
                handleJsonSign(httpExch, queryParams);
            } else if (uri.startsWith("/seal?")) {
                Sealing.handleJsonSealing(httpExch, queryParams);
            } else if (uri.startsWith("/getSealingCredentials")) {
                FTSSealer.getCredentials(httpExch);
            } else if (uri.startsWith("/idp_")) {
                handleIdp(httpExch, uri, queryParams);
            } else if (uri.startsWith("/getFile")) {
                handleGetFile(httpExch);
            } else if (uri.startsWith("/perf")) {
                PerfTest.start(httpExch);
            } else if (uri.startsWith("/viewPerf")) {
                PerfTest.view(httpExch);
            } else if (uri.startsWith("/test")) {
                randomTest(httpExch);
            } else if (uri.startsWith("/jumpToRemoteSign")) {
                jumpToRemoteSign(httpExch);
            } else if (uri.startsWith("/jumpToJwkUri")) {
                redirectToURL(httpExch, config.getProperty("remoteTokenSignAPI") + "/oauth2/jwk_uri");
            } else if (uri.startsWith("/goto")) {
                String prop = "guiMinioUrl";
                if (uri.endsWith("Keycloak"))
                    prop = "keyCloakAdminUrl";
                redirectToURL(httpExch, config.getProperty(prop));
            } else if (uri.startsWith("/remoteSign")) {
                respond(httpExch, 200, "text/plain", (tokenRemoteSign ? "ON" : "OFF").getBytes());
            } else if (uri.startsWith("/status")) {
                if (uri.endsWith("Set")) {
                    if (uri.endsWith("RemoteSet"))
                        tokenRemoteSign = !tokenRemoteSign;
                    else if (uri.endsWith("OAuthSet"))
                        oAuthMode = !oAuthMode;
                    httpExch.getResponseHeaders().add("Location", "/");
                    httpExch.sendResponseHeaders(303, 0);
                    httpExch.close();
                } else {
                    String status = "{ \"remoteSign\": " + tokenRemoteSign + ", \"oauth\": " + oAuthMode + "}";
                    respond(httpExch, 200, "application/json", status.getBytes());
                }
            } else {
                handleStatic(httpExch, uri);
            }
        } catch (Exception e) {
            try {
                System.out.println("ERR in Standalone.handle(): " + e.toString());
                e.printStackTrace();
                respond(httpExch, 500, "text/html", e.toString().getBytes());
            } catch (Exception e1) {
                e1.printStackTrace();
            }
        }
    }

    private void redirectToURL(HttpExchange httpExch, String redirectURL) throws IOException {
        System.out.println("Redirect to : " + redirectURL);
        httpExch.getResponseHeaders().add("Location", redirectURL);
        httpExch.sendResponseHeaders(303, 0);
        httpExch.close();
    }

    private void jumpToRemoteSign(HttpExchange httpExch) throws IOException {
        String query = httpExch.getRequestURI().getQuery();
        if (query == null)
            query = "";
        String uri = "";
        int pos = query.indexOf("uri=");
        if (pos != -1) {
            int endPos = query.indexOf('&', pos);
            if (endPos != -1) {
                uri = query.substring(pos + 4, endPos);
                query = query.substring(0, pos) + query.substring(endPos + 1);
            }
        }

        String redirectURL = config.getProperty("guiRemoteSignURL") + "/" + uri;
        if (!query.isEmpty())
            redirectURL += "?" + query;
        redirectToURL(httpExch, redirectURL);
    }

    private void randomTest(HttpExchange httpExch) {

    }

    private void handleSwagger(Map<String, String> queryParams, HttpExchange httpExch) throws IOException {
        String propName = "";
        switch (queryParams.get("to")) {
            case "signval":
                propName = "signAPI";
                break;
            case "idp":
                propName = "idpAPI";
                break;
            case "seal":
                propName = "ftsSealerAPI";
                break;
            case "rsign":
                propName = "remoteSignAPI";
                break;
        }

        redirectToURL(httpExch, config.getProperty(propName) + "/swagger-ui/index.html");
    }

    private void handleIdp(HttpExchange httpExch, String uri, Map<String, String> queryParams) throws Exception {

        if (uri.startsWith("/idp_jump")) {
            String redirectUrl = config.getProperty("idpGuiUrl") + "?redirect_uri="
                    + URLEncoder.encode(config.getProperty("mintestURL") + "/idp_land", StandardCharsets.UTF_8)
                    + "&client_id=" + queryParams.get("client_id") + "&scope="
                    + URLEncoder.encode(queryParams.get("scope"), StandardCharsets.UTF_8);
            redirectToURL(httpExch, redirectUrl);
        } else {
            String response = queryParams.get("error");
            if (response == null) {
                JWEObject jweObject = JWEObject.parse(queryParams.get("code"));
                String jwtString = new ObjectMapper().writerWithDefaultPrettyPrinter().writeValueAsString(jweObject);
                response = formatParam(queryParams, "scope") + formatParam(queryParams, "code") + "<pre>" + jwtString
                        + "</pre>";
            }
            respond(httpExch, 200, "text/html", ("<HTML>" + response + "</HTML>").getBytes());
        }
    }

    private static String formatParam(Map<String, String> queryParams, String name) {
        return "<p>" + name + ": " + URLDecoder.decode(queryParams.get(name), StandardCharsets.UTF_8) + "</p>";
    }

    private void handleHook(HttpExchange httpExch) throws IOException {

        if ("POST".equals(httpExch.getRequestMethod())) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            copyStream(httpExch.getRequestBody(), bos);
            System.out.println(bos.toString());
        }
        httpExch.getResponseHeaders().add("Access-Control-Allow-Headers", "content-type");
        httpExch.getResponseHeaders().add("Access-Control-Allow-Origin", "*");
        httpExch.sendResponseHeaders(200, 0);
        httpExch.close();
    }

    private void validate(HttpExchange httpExch, Map<String, String> queryParams) throws Exception {

        System.out.println("Validating file : " + queryParams);

        String json = "{" +
                "\"signedDocument\": {" + getValidateFileAsJSONField("bytes", queryParams, "file") + "}," +
                "\"trust\": {";

        String certs = getValidateFileAsJSONField("certs", queryParams, "cert*");
        if (!certs.isEmpty())
            json += certs + ",";

        String keyStore = getValidateFileAsJSONField("keystore", queryParams, "keystore");
        if (!keyStore.isEmpty()) {
            json += keyStore + ",";
            String password = queryParams.get("password");
            if (password != null)
                json += "\"password\": \"" + password + "\",";
        }

        if (json.endsWith(","))
            json = json.substring(0, json.length() - 1);
        json += "} }";
        String reply = postJson(config.getProperty("validationSvcURL") + "/validation/validateSignature", json);
        respond(httpExch, 200, "text/plain", reply.getBytes());
    }

    private String getValidateFileAsJSONField(String jsonFieldName, Map<String, String> queryParams, String fieldName)
            throws IOException {
        StringBuffer sb = new StringBuffer();
        sb.append("\"").append(jsonFieldName).append("\": ");
        if (fieldName.endsWith("*")) {
            sb.append("[ ");
            fieldName = fieldName.substring(0, fieldName.length() - 1);
            int count = 0;
            while (true) {
                String fName = queryParams.get(fieldName + Integer.toString(count++));
                if (fName == null) {
                    if (count == 1)
                        return "";
                    break;
                }
                getValidateFile(sb, fName);
                sb.append(",");
            }
            sb.setLength(sb.length() - 1);
            sb.append(" ]");
        } else {
            String fName = queryParams.get(fieldName);
            if (fName == null)
                return "";
            getValidateFile(sb, fName);
        }
        return sb.toString();
    }

    private void getValidateFile(StringBuffer sb, String fileName) throws IOException {
        System.out.println("Reading file : " + fileName);
        Path filePath = Paths.get("files/validate/" + sanitize(fileName));
        sb.append("\"").append(Base64.getEncoder().encodeToString(Files.readAllBytes(filePath))).append("\"");
    }

    private void handleStatic(HttpExchange httpExch, String uri) throws IOException {
        List<String> tagsToFilter = new ArrayList<>();
        int httpStatus = 200;
        byte[] bytes = null;
        String contentType = "text/plain";

        try {
            uri = uri.substring(1);
            if (uri.isEmpty()) {
                uri = "static/index.html";
                if (!showSealing)
                    tagsToFilter.add("SEALING");
                if (!showIDP)
                    tagsToFilter.add("IDP");
            } else {
                // Harden inputs
                if (!uri.startsWith("static"))
                    throw new NoSuchFileException("Not so fast here !");
                uri = uri.replaceAll("\\.\\.", "").replaceAll("~", "");
            }

            Path path = Paths.get(uri);

            System.out.println("Reading static file: " + uri);
            bytes = filterTags(Files.readAllBytes(path), tagsToFilter);

            contentType = mimeTypeFor(path.getFileName().toString());

        } catch (NoSuchFileException e) {
            httpStatus = 404;
            bytes = "File not found".getBytes();
        } catch (IOException e) {
            httpStatus = 500;
            bytes = "Error".getBytes();
        }
        System.out.println("Returning : " + httpStatus + " - " + contentType + " - " + bytes.length);
        respond(httpExch, httpStatus, contentType, bytes);
    }

    private byte[] filterTags(byte[] bytes, List<String> tagsToFilter) {
        String bytesStr = null;
        for (String tag : tagsToFilter) {
            if (bytesStr == null)
                bytesStr = new String(bytes);
            int beginPos = bytesStr.indexOf('<' + tag + '>');
            if (beginPos != -1) {
                String end = "</" + tag + '>';
                int endPos = bytesStr.indexOf(end, beginPos);
                if (endPos != -1)
                    bytesStr = bytesStr.substring(0, beginPos) + bytesStr.substring(endPos + end.length());
            }
        }
        return bytesStr != null ? bytesStr.getBytes() : bytes;
    }

    /**
     * get list of input files
     */
    private void getFileList(HttpExchange httpExch) throws Exception {
        // Get the unsigned file names
        respond(httpExch, 200, "text/html", String.join(",", Arrays.asList(inFilesDir.list())).getBytes());
    }

    private String makeJson(String rawJson) throws Exception {
        StringBuilder sb = new StringBuilder();
        int len = rawJson.length();
        int off = 0;
        while (len != off) {
            char c = rawJson.charAt(off++);
            switch (c) {
                case '\'':
                    sb.append('"');
                    break;

                case '@':
                    c = rawJson.charAt(off++);
                    if (c == 'o')
                        sb.append("{\n");
                    else if (c == 'c')
                        sb.append("\n}");
                    else if (c == 'O')
                        sb.append("[\n");
                    else if (c == 'C')
                        sb.append("\n]");
                    else if (c == 's')
                        sb.append(": ");
                    else if (c == 'S')
                        sb.append(",\n");
                    else
                        System.out.println("ERROR in URL at position : " + --off + " - " + rawJson.substring(off));
                    break;

                default:
                    sb.append(c);
                    break;
            }
        }
        return sb.toString();
    }

    private void handleJsonSign(HttpExchange httpExch, Map<String, String> queryParams) throws Exception {
        getNewClient();
        String json = makeJson(queryParams.get("json"));
        boolean multidoc = json.contains("inputs");

        List<String> filesToUpload = new ArrayList<>();
        String filename = null;
        String outFiles;
        if (multidoc) {
            System.out.println("Multifile");
            json = json.replaceFirst("\\{", "{\n\"bucket\":\"" + s3UserName + "\",\n"
                    + (oAuthMode ? getOAuthCreds() : "\"password\":\"" + secConfig.getProperty("s3Passwd") + "\","));

            outFiles = getToken(json, "outFilePath");
            if (outFiles != null && outFiles.isEmpty())
                outFiles = null;

            boolean multiBatch = queryParams.get("times") != null;
            if (multiBatch) {
                // Saving the real filename for uploading purposes
                filename = json.replaceAll("(?s).*filePath\": *\"([^\"]*)\".*", "$1");
                String ext = filename.replaceAll(".*\\.(.*)", "$1");
                // Multiply the inputs array according to the "times" parameter
                String multipleInputs = "";
                int count = Integer.parseInt(queryParams.get("times"));
                String displayName = queryParams.get("displayName");
                if (displayName == null)
                    displayName = "";

                while (count-- != 0)
                    multipleInputs += "{\n \"filePath\": \"" + displayName + count + "." + ext + "\"\n},";

                json = json.replaceAll("(?s)(.*\"inputs\": \\[).*(\\].*)",
                        "$1" + multipleInputs.substring(0, multipleInputs.length() - 1) + "$2");
            }
            addTokens(json, "filePath", filesToUpload);

            if (outFiles == null) {
                String prefix = getToken(json, "outPathPrefix");
                outFiles = "";
                for (String inFile : filesToUpload)
                    outFiles = outFiles + prefix + inFile + ",";

                if (!outFiles.isEmpty())
                    outFiles = outFiles.substring(0, outFiles.length() - 1);
            }

            addTokens(json, "pspFilePath", filesToUpload);
            addTokens(json, "displayXsltPath", filesToUpload);
            addTokens(json, "outXsltPath", filesToUpload);

        } else {
            System.out.println("Singlefile");
            json = json.replaceFirst("\\{", "{\n\"name\":\"" + s3UserName + "\",\n"
                    + (oAuthMode ? getOAuthCreds() : "\"pwd\":\"" + secConfig.getProperty("s3Passwd") + "\","));

            addTokens(json, "psp", filesToUpload);
            addTokens(json, "xslt", filesToUpload);
            addTokens(json, "in", filesToUpload);

            outFiles = getToken(json, "out");
        }

        for (int i = filesToUpload.size() - 1; i >= 0; i--)
            if (filesToUpload.get(i).startsWith("notFound"))
                filesToUpload.remove(i);

        uploadFiles(filesToUpload, filename);

        System.out.println("Out file(s) : " + outFiles);

        createTokenAndRedirect(
                config.getProperty("signValSvcURL") + "/signing/getTokenForDocument" + (multidoc ? "s" : ""), json,
                outFiles, String.join(",", filesToUpload), queryParams, httpExch);
    }

    private void createTokenAndRedirect(String url, String json, String out, String filesToDelete,
            Map<String, String> queryParams, HttpExchange httpExch) throws Exception {
        System.out.println("JSON for the getToken call:\n" + json);
        String token = postJson(url, json);

        System.out.println("  DONE, received token = " + token);

        // 3. Do a redirect to the BOSA DSS front-end
        // Format:
        // https://{host:port}/sign/{token}?redirectURL={callbackURL}&language={language}&name={name}

        boolean noRedirect = queryParams.get("noRedirect") != null
                && "true".compareTo(queryParams.get("noRedirect")) == 0;

        System.out.println("\n3. Redirect to the BOSA DSS front-end");
        String callbackURL = config.getProperty("mintestURL") + "/callback?out=" + out + "&toDelete=" + filesToDelete;
        System.out.println("  Callback: " + callbackURL);
        String redirectUrl = (config.getProperty(tokenRemoteSign ? "guiRemoteTokenSignURL" : "guiSignURL")) + "/sign/"
                + URLEncoder.encode(token, StandardCharsets.UTF_8) + "?";
        if (!noRedirect)
            redirectUrl += "redirectUrl=" + URLEncoder.encode(callbackURL, StandardCharsets.UTF_8) + "&";
        redirectUrl += "HookURL=" + URLEncoder.encode(config.getProperty("mintestURL") + "/hook",
                StandardCharsets.UTF_8);
        if (tokenRemoteSign)
            redirectUrl += "&logging=DEBUG"; // Activate debug log for gui-remotesign

        for (String key : queryParams.keySet()) {
            if (!key.equals("json") && !key.equals("noRedirect"))
                redirectUrl += "&" + key + "=" + queryParams.get(key);
        }

        redirectToURL(httpExch, redirectUrl);
        System.out.println(
                noRedirect ? "Done, no callback expected..." : "  DONE, now waiting till we get a callback...");
    }

    /**
     * In handleSign(), we specified a callback to this service after the signature
     * process is done.
     * E.g. /callback?out=signed_test.pdf&err=1&details=user_cancelled
     * The first part has been specified completely by us previously, only the 'err'
     * and 'details'
     * have been added by the caller
     */
    private void handleCallback(HttpExchange httpExch, Map<String, String> queryParams) throws Exception {

        System.out.println("\n4. Callback");

        String outFiles = queryParams.get("out"); // this one we specified ourselves in handleSign()

        // These params were added by the BOSA DSS/front-end in case of an error
        String ref = queryParams.get("ref");
        String err = queryParams.get("err");
        String details = queryParams.get("details");

        String htmlBody = "";
        if (null == err) {
            // If the signing was successful, download the signed file

            for (String out : outFiles.split(",")) {
                System.out.println("  Trying to downloading file " + out + " from the S3 server");
                try {
                    InputStream stream = getClient()
                            .getObject(GetObjectArgs.builder().bucket(s3UserName).object(out).build());
                    if (!outFilesDir.exists())
                        outFilesDir.mkdirs();

                    File f = new File(outFilesDir, sanitize(out));
                    copyStream(stream, Files.newOutputStream(f.toPath()));
                    System.out.println("    File is downloaded to " + f.getAbsolutePath());
                } catch (ErrorResponseException e) {
                    if (e.errorResponse().code().equals("NoSuchKey"))
                        System.out.println("  Not Found (probably not signed)");
                    else
                        System.out.println("  Exception " + e);
                }
            }

            htmlBody = "Thank you for signing<br>";
        } else {
            // Handle the errror. Here we just show the error info

            System.out.println("  Error: " + err);
            System.out.println("  Reference: " + ref);
            System.out.println("  Details: " + details);

            htmlBody = "Signing failed\n\n<br><br>\nReference: " + ref + "<br>\nError: " + err +
                    (null == details ? "" : ("\n<br>\nDetails: " + URLDecoder.decode(details, StandardCharsets.UTF_8))) +
                    "<br><br>\n\nClick <a href=\"/\">here</a> to try again\n";
        }

        // Delete everything the S3 server
        if (cleanupTempFiles) {
            String filesToDelete = queryParams.get("toDelete");
            if (!filesToDelete.equals("")) {
                for (String fileToDelete : queryParams.get("toDelete").split(",")) {
                    deleteFileFromBucket(fileToDelete);
                }
            }

            for (String fileToDelete : outFiles.split(",")) {
                deleteFileFromBucket(fileToDelete);
                deleteFileFromBucket(fileToDelete + ".validationreport.json");
            }
        }

        // Return a message to the user
        String html = HTML_START + htmlBody + HTML_END;
        respond(httpExch, 200, "text/html", html.getBytes());
    }
}
