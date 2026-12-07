package com.proxyTether.session;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

/**
 * Guards the source files against the encoding damage that once silently broke the build.
 *
 * <p>Writing a UTF-8 Java file with a GBK-reading text tool double-encodes it: the literals turn
 * into mojibake such as "鐑偣" while {@code javac} still compiles them, so the failure only shows up
 * as unreadable text on the device. These checks fail loudly instead:
 *
 * <ul>
 *   <li>a byte-order mark at the start of a source file (javac rejects it at {@code release 8});</li>
 *   <li>mojibake markers produced by GBK-then-UTF-8 round trips;</li>
 *   <li>U+FFFD replacement characters, which mean the bytes were not valid UTF-8.</li>
 * </ul>
 */
public final class SourceEncodingTest {
    private static int checks;
    /**
     * Characters that appear only when UTF-8 Chinese text is decoded as GBK and re-encoded.
     * They are common enough in the corrupted output and absent from legitimate text here.
     */
    private static final String[] MOJIBAKE = {
            "\u9411", "\u9368", "\u9551", "\u59dd", "\u5be4", "\u93a3", "\u9ad4",
            "\u9427", "\u93c8", "\u93ba", "\u6d93", "\u93b4", "\u5b2d"
    };

    private static void ok(boolean result, String what) {
        if (!result) throw new AssertionError("check " + checks + ": " + what);
        ++checks;
    }

    public static void main(String[] args) throws IOException {
        Path root = Paths.get(args.length > 0 ? args[0] : ".");
        List<Path> sources = new ArrayList<Path>();
        Files.walk(root).filter(path -> path.toString().endsWith(".java")).sorted().forEach(sources::add);
        ok(!sources.isEmpty(), "found Java sources under " + root.toAbsolutePath());

        for (Path source : sources) {
            String name = source.getFileName().toString();
            byte[] raw = Files.readAllBytes(source);

            // 1. No byte-order mark: javac -encoding UTF-8 rejects it at release 8.
            boolean bom = raw.length >= 3 && (raw[0] & 0xFF) == 0xEF
                    && (raw[1] & 0xFF) == 0xBB && (raw[2] & 0xFF) == 0xBF;
            ok(!bom, name + ": no UTF-8 BOM");

            // 2. The bytes must be valid UTF-8; decoding with replacement detection proves it.
            java.nio.charset.CharsetDecoder strict = StandardCharsets.UTF_8.newDecoder();
            String text;
            try {
                text = strict.decode(java.nio.ByteBuffer.wrap(raw)).toString();
                ++checks;
            } catch (java.nio.charset.CharacterCodingException error) {
                throw new AssertionError("check " + checks + ": " + name + ": not valid UTF-8");
            }

            // 3. No replacement characters.
            ok(text.indexOf('\uFFFD') < 0, name + ": no U+FFFD replacement character");

            // 4. No double-encoded Chinese.
            for (String marker : MOJIBAKE) {
                if (text.indexOf(marker) >= 0) {
                    throw new AssertionError("check " + checks + ": " + name
                            + ": mojibake marker " + marker + " present");
                }
            }
            ++checks;
        }
        System.out.println("PASS " + checks + " source-encoding checks across " + sources.size() + " files");
    }
}