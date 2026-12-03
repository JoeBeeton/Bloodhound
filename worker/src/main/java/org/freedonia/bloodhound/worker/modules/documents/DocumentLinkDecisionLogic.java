package org.freedonia.bloodhound.worker.modules.documents;

import java.net.URI;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.freedonia.bloodhound.common.net.RegistrableDomains;

/**
 * Pure interpretation of an already-fetched homepage body into a bounded
 * list of in-scope document URLs worth downloading (see {@link #inScope(String, String)}) - no network calls,
 * fully unit-testable. Deliberately only looks at the homepage a module
 * already fetched for itself (genuinely passive, equivalent to a browser
 * loading one page) rather than crawling further - multi-page crawling is a
 * different, larger feature than "does this page link to a document that
 * leaks metadata."
 */
public final class DocumentLinkDecisionLogic {

    /** Bounded so one page linking to dozens of documents doesn't turn into dozens of downloads. */
    static final int MAX_DOCUMENTS_PER_HOST = 5;

    private static final Pattern HREF_PATTERN = Pattern.compile("(?i)href\\s*=\\s*[\"']([^\"'#]+)[\"']");
    private static final List<String> DOCUMENT_EXTENSIONS =
            List.of(".pdf", ".docx", ".doc", ".xlsx", ".xls", ".pptx", ".ppt");

    private DocumentLinkDecisionLogic() {}

    public static List<String> extractDocumentUrls(String pageUrl, String html) {
        if (html == null || html.isBlank()) {
            return List.of();
        }
        URI base;
        try {
            base = URI.create(pageUrl);
        } catch (Exception e) {
            return List.of();
        }
        String baseHost = base.getHost();

        Set<String> results = new LinkedHashSet<>();
        Matcher matcher = HREF_PATTERN.matcher(html);
        while (matcher.find() && results.size() < MAX_DOCUMENTS_PER_HOST) {
            String href = matcher.group(1);
            if (extensionOf(href) == null) {
                continue;
            }
            try {
                URI resolved = base.resolve(href);
                String scheme = resolved.getScheme();
                if (scheme == null || !(scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))) {
                    continue;
                }
                // A security review found this had no host restriction at all: any http(s) link
                // with a document extension, anywhere on the internet, got downloaded (up to
                // MAX_DOCUMENTS_PER_HOST) and parsed by PDFBox/POI on the shared worker - an
                // untrusted-document-parser attack surface plus a bounded open fetch of arbitrary
                // third-party URLs. See inScope for which hosts count as the target's own.
                if (!inScope(resolved.getHost(), baseHost)) {
                    continue;
                }
                results.add(resolved.toString());
            } catch (Exception e) {
                // Malformed href attribute - skip it, not worth failing the whole page over.
            }
        }
        return List.copyOf(results);
    }

    /**
     * Whether a document at {@code url} belongs to the scanned host's organisation: an http(s) URL
     * whose host passes {@link #inScope(String, String)}. Also the redirect policy for document
     * downloads (DocumentFetcher#fetchDocument): a linked document that redirects out of scope is
     * not followed, so another organisation's file is never downloaded and reported under the
     * target's URL.
     */
    public static boolean inScope(URI url, String scannedHost) {
        if (url == null) {
            return false;
        }
        String scheme = url.getScheme();
        if (scheme == null || !(scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))) {
            return false;
        }
        return inScope(url.getHost(), scannedHost);
    }

    /**
     * The document-scope decision: a linked document is the target's own when its host is the
     * scanned host itself, or shares the scanned host's organizational domain
     * ({@link RegistrableDomains#organizationalDomain}, Public Suffix List ICANN + PRIVATE
     * sections). Every scanned host is the target's root or one of its subdomains, so in practice
     * that is "anywhere under the target's own organizational domain": {@code www.example.com}
     * linking {@code docs.example.com/handbook.pdf} or {@code example.com/x.pdf} is in, and so is
     * the same pattern under a multi-label suffix ({@code www.example.co.uk} linking
     * {@code files.example.co.uk}).
     *
     * <p>What it replaced: a hand-rolled check (no public suffix list was available then) that
     * accepted the scanned host's own subdomains at any depth plus its immediate parent, and
     * nothing else - so a sibling subdomain ({@code www} linking {@code assets}), the commonest
     * legitimate case, was rejected, while the reverse direction needed a one-label bound to stop
     * {@code https://com/x.pdf} counting as "the parent".
     *
     * <p>Out of scope, as before: a document on any other organisation's host - a third-party
     * CDN, file-sharing or SaaS host linked from the customer's page. That is a judgement call:
     * the link is the customer's choice and the file may well be theirs, but the host is not, so
     * the scanner cannot attribute what that host serves (or will serve tomorrow) to the target,
     * the finding would be keyed on someone else's URL, and fetching and parsing arbitrary
     * third-party documents is the parser-attack-surface problem described above. A private
     * suffix counts as its own organisation: a page on {@code foo.github.io} does not pull in
     * {@code bar.github.io}. A host with no organizational domain (an IP literal, a bare public
     * suffix like {@code com}) matches only itself.
     */
    public static boolean inScope(String linkHost, String scannedHost) {
        if (linkHost == null || scannedHost == null) {
            return false;
        }
        String link = RegistrableDomains.normalize(linkHost);
        String scanned = RegistrableDomains.normalize(scannedHost);
        if (link.equals(scanned)) {
            return true;
        }
        Optional<String> scannedOrg = RegistrableDomains.organizationalDomain(scanned);
        return scannedOrg.isPresent() && scannedOrg.equals(RegistrableDomains.organizationalDomain(link));
    }

    private static String extensionOf(String href) {
        String path = href.toLowerCase(Locale.ROOT).split("[?#]", 2)[0];
        for (String ext : DOCUMENT_EXTENSIONS) {
            if (path.endsWith(ext)) {
                return ext;
            }
        }
        return null;
    }
}
