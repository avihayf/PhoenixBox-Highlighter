package burp;

import java.net.IDN;
import java.util.Locale;

/** A DNS host or label-boundary wildcard; never performs a DNS lookup. */
record DomainScope(String domain, boolean wildcard, boolean includeRoot) {
    static DomainScope parse(String pattern, boolean includeRoot) {
        if (pattern == null) throw invalid();
        String input = pattern.trim();
        boolean wildcard = input.startsWith("*.");
        String domain = normalize(wildcard ? input.substring(2) : input);
        return new DomainScope(domain, wildcard, wildcard && includeRoot);
    }

    static String normalize(String host) {
        if (host == null || host.isEmpty()) throw invalid();
        String ascii;
        try {
            ascii = IDN.toASCII(host, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException e) {
            throw invalid();
        }
        if (ascii.endsWith(".")) ascii = ascii.substring(0, ascii.length() - 1);
        if (ascii.length() > 253 || !ascii.contains(".") || ascii.matches("[0-9.]+")) throw invalid();
        for (String label : ascii.split("\\.", -1)) {
            if (label.isEmpty() || label.length() > 63 || !label.matches("[a-z0-9](?:[a-z0-9-]*[a-z0-9])?")) {
                throw invalid();
            }
        }
        return ascii;
    }

    String pattern() { return (wildcard ? "*." : "") + domain; }

    boolean matches(String host) {
        try {
            String normalized = normalize(host);
            return normalized.equals(domain) ? !wildcard || includeRoot
                    : wildcard && normalized.endsWith("." + domain);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException("Enter a domain such as example.com or *.example.com (no URL, port or path).");
    }
}
