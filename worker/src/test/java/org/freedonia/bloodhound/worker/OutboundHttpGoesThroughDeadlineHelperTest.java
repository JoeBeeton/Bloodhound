package org.freedonia.bloodhound.worker;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * Keeps the rule "every outbound HTTP exchange in the worker has a total deadline" true as code
 * is added. The rule is enforced in one place - {@code SafeHttpGet.send} (and {@code get}, built
 * on it) in bloodhound-common - and that only works if nothing calls the JDK client's own
 * {@code send}/{@code sendAsync} directly, or reintroduces {@code BodyHandlers.ofString()} /
 * {@code ofByteArray()}, which buffer a response of any size.
 *
 * <p>A security review found the JDK client's request timeout stops at response headers, so any
 * direct call is a place one hostile host can hold a thread for as long as it keeps sending
 * (see SafeHttpGet#send). Fifteen call sites had to be moved; this scan of the worker's main
 * sources is what stops the sixteenth from being written the old way. It is a text scan, not a
 * type-aware one - deliberately simple, and it errs towards flagging: anything it flags that is
 * genuinely not an HttpClient call can be renamed or added to the short allow-list below with a
 * reason.
 */
class OutboundHttpGoesThroughDeadlineHelperTest {

    private static final Path MAIN_SOURCES = Path.of("src/main/java");

    /** An identifier ending in "client" (client, githubClient, reachabilityClient, ...) calling send/sendAsync. */
    private static final Pattern DIRECT_SEND = Pattern.compile("\\b\\w*[cC]lient\\s*\\.\\s*send(?:Async)?\\s*\\(");

    private static final Pattern UNBOUNDED_BODY_HANDLER =
            Pattern.compile("BodyHandlers\\s*\\.\\s*(?:ofString|ofByteArray|ofLines|ofFile)\\s*\\(");

    private static List<String> violations(Pattern pattern) throws IOException {
        assertThat(Files.isDirectory(MAIN_SOURCES)).as("run from the worker module directory").isTrue();
        List<String> found = new ArrayList<>();
        try (Stream<Path> files = Files.walk(MAIN_SOURCES)) {
            for (Path file : files.filter(f -> f.toString().endsWith(".java")).toList()) {
                List<String> lines = Files.readAllLines(file);
                for (int i = 0; i < lines.size(); i++) {
                    String line = lines.get(i);
                    String trimmed = line.strip();
                    if (trimmed.startsWith("*") || trimmed.startsWith("//") || trimmed.startsWith("/*")) {
                        continue; // comments legitimately describe the old calls
                    }
                    Matcher m = pattern.matcher(line);
                    if (m.find()) {
                        found.add(MAIN_SOURCES.relativize(file) + ":" + (i + 1) + "  " + trimmed);
                    }
                }
            }
        }
        return found;
    }

    @Test
    void noWorkerCodeCallsTheJdkHttpClientDirectly() throws IOException {
        assertThat(violations(DIRECT_SEND))
                .as("direct HttpClient.send/sendAsync calls - use SafeHttpGet.send(client, request, handler, "
                        + "totalDeadline) so the exchange has a deadline that covers the body")
                .isEmpty();
    }

    @Test
    void noWorkerCodeUsesABodyHandlerThatBuffersAnUnboundedResponse() throws IOException {
        assertThat(violations(UNBOUNDED_BODY_HANDLER))
                .as("unbounded body handlers - use BodyHandlers.ofInputStream() with SafeHttpGet.readCappedUtf8/"
                        + "readCappedBytes")
                .isEmpty();
    }

    @Test
    void theScanActuallySeesTheWorkerSources() throws IOException {
        // Guards the guard: if the path or the comment filter were wrong, the two tests above
        // would pass by finding nothing at all.
        Pattern helperCalls = Pattern.compile("SafeHttpGet\\s*\\.\\s*(?:send|get|getWithRedirectChainHeaders)\\s*\\(");
        assertThat(violations(helperCalls).size()).isGreaterThanOrEqualTo(20);
    }
}
