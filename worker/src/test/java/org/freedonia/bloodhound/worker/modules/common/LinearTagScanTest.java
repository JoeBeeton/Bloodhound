package org.freedonia.bloodhound.worker.modules.common;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * Two claims about {@link LinearTagScan}: it finds exactly what a plain {@code while (find())}
 * loop finds, and it does so in linear time on the page that makes the plain loop quadratic.
 * Tested with the two real patterns it is used with.
 */
class LinearTagScanTest {

    private static final Pattern SCRIPT_OPEN = Pattern.compile("(?i)<script\\b");
    private static final Pattern SCRIPT_SRC = Pattern.compile("(?i)<script\\b[^>]*\\bsrc\\s*=\\s*[\"']([^\"']+)[\"']");
    private static final Pattern EMBED_OPEN = Pattern.compile("(?i)<(?:script|iframe)\\b");
    private static final Pattern EMBED_SRC =
            Pattern.compile("(?i)<(?:script|iframe)\\b[^>]*\\bsrc\\s*=\\s*[\"']([^\"']+)[\"']");

    private static List<String> plainLoop(Pattern whole, String html) {
        List<String> found = new ArrayList<>();
        Matcher m = whole.matcher(html);
        while (m.find()) {
            found.add(m.start() + ":" + m.end() + ":" + m.group(1));
        }
        return found;
    }

    private static List<String> linear(Pattern open, Pattern whole, String html) {
        List<String> found = new ArrayList<>();
        LinearTagScan.forEachMatch(open, whole, html, m -> found.add(m.start() + ":" + m.end() + ":" + m.group(1)));
        return found;
    }

    @Test
    void ordinaryPage_sameMatchesAsThePlainLoop() {
        String html = "<html><head><script src=\"/static/app.1a2b.js\"></script>"
                + "<SCRIPT async data-x='y' SRC = '/static/vendor.js' ></SCRIPT>"
                + "<script>var inline = 1 > 0;</script>"
                + "<iframe title=\"map\" src=\"https://maps.example/embed\"></iframe>"
                + "<script type=\"module\" crossorigin src=\"https://cdn.example/lib.js\" integrity=\"sha384-abc\">"
                + "</script><scripted src='not-a-script-tag.js'></body></html>";

        assertThat(linear(SCRIPT_OPEN, SCRIPT_SRC, html)).isEqualTo(plainLoop(SCRIPT_SRC, html)).hasSize(3);
        assertThat(linear(EMBED_OPEN, EMBED_SRC, html)).isEqualTo(plainLoop(EMBED_SRC, html)).hasSize(4);
    }

    @Test
    void awkwardShapes_sameMatchesAsThePlainLoop() {
        List<String> pages = List.of(
                "",
                "<script",
                "<script src=",
                "<script src=\"unterminated",
                "<script <script src='a.js'>",
                "<script><script src='a.js'>",
                "<script x='>' src='a.js'>",
                "<script src='a.js' <script src='b.js'>",
                "<script src='a>b.js'><script src=\"c.js\">",
                "<iframe <script src='' src='x'>",
                "<script\nsrc\n=\n'multi\nline.js'\n>",
                "<script src='one'<script src='two'><script>",
                "<script src=\"a\"<iframe src='b'<script src='c'");

        for (String page : pages) {
            assertThat(linear(SCRIPT_OPEN, SCRIPT_SRC, page)).as(page).isEqualTo(plainLoop(SCRIPT_SRC, page));
            assertThat(linear(EMBED_OPEN, EMBED_SRC, page)).as(page).isEqualTo(plainLoop(EMBED_SRC, page));
        }
    }

    @Test
    void randomPagesFromTagFragments_sameMatchesAsThePlainLoop() {
        // The equivalence argument in LinearTagScan's javadoc, checked by brute force: random
        // concatenations of exactly the fragments that matter to these patterns. Fixed seed.
        String[] fragments = {
            "<script", "<iframe", "<SCRIPT", " ", ">", "src", "=", "\"", "'", "a.js", "x", "<", "\n", " src='b.js'",
            " src=\"c.js\"", "><", "script", "s"
        };
        Random random = new Random(20261110L);
        for (int page = 0; page < 20_000; page++) {
            StringBuilder html = new StringBuilder();
            int pieces = 1 + random.nextInt(14);
            for (int i = 0; i < pieces; i++) {
                html.append(fragments[random.nextInt(fragments.length)]);
            }
            String text = html.toString();
            assertThat(linear(SCRIPT_OPEN, SCRIPT_SRC, text)).as(text).isEqualTo(plainLoop(SCRIPT_SRC, text));
            assertThat(linear(EMBED_OPEN, EMBED_SRC, text)).as(text).isEqualTo(plainLoop(EMBED_SRC, text));
        }
    }

    @Test
    void stoppingEarly_stopsTheScan() {
        String html = "<script src='1.js'></script><script src='2.js'></script><script src='3.js'></script>";
        List<String> seen = new ArrayList<>();

        LinearTagScan.forEachMatch(SCRIPT_OPEN, SCRIPT_SRC, html, m -> {
            seen.add(m.group(1));
            return seen.size() < 2;
        });

        assertThat(seen).containsExactly("1.js", "2.js");
    }

    @Test
    void adversarialPage_thatMakesThePlainLoopQuadratic_isScannedInMilliseconds() {
        // 300 KB (the homepage cap) of "<script " with no ">" anywhere: ~37,500 tag starts, each
        // of which sends the plain loop to the end of the document and back. Measured at tens
        // of seconds for the plain loop; it is not run here for that reason.
        String html = "<script ".repeat(300_000 / 8);
        String iframes = "<iframe<".repeat(300_000 / 8);
        String almost = "<script src ".repeat(300_000 / 12);
        linear(SCRIPT_OPEN, SCRIPT_SRC, "<script src='warm-up.js'>"); // class loading out of the measurement

        long start = System.nanoTime();
        assertThat(linear(SCRIPT_OPEN, SCRIPT_SRC, html)).isEmpty();
        assertThat(linear(EMBED_OPEN, EMBED_SRC, html)).isEmpty();
        assertThat(linear(EMBED_OPEN, EMBED_SRC, iframes)).isEmpty();
        assertThat(linear(SCRIPT_OPEN, SCRIPT_SRC, almost)).isEmpty();
        long elapsedMs = (System.nanoTime() - start) / 1_000_000;

        assertThat(elapsedMs).as("four scans of 300 KB adversarial pages").isLessThan(1_000);
    }

    @Test
    void adversarialPage_withManyClosedTags_isAlsoLinear() {
        // The skip-to-'>' must not itself degrade when there are a great many short tags.
        String html = "<script x>".repeat(30_000) + "<script src='last.js'>";

        long start = System.nanoTime();
        List<String> found = linear(SCRIPT_OPEN, SCRIPT_SRC, html);
        long elapsedMs = (System.nanoTime() - start) / 1_000_000;

        assertThat(found).hasSize(1).first().asString().endsWith(":last.js");
        assertThat(elapsedMs).isLessThan(1_000);
    }
}
