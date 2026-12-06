package com.zfkirke0109.threatscanner.engine.identity;

import com.zfkirke0109.threatscanner.engine.Check;
import java.util.List;

/**
 * AOSP's {@code FrameworkParsingPackageUtils.validateName} for an app's package, read 2026-12-06. The app's
 * {@code ApkTextTest} checks the same cases on screen.
 */
public final class PackageNamesTest {
    public static void testNamesAndroidWouldRefuse() {
        for (String name : List.of("org.example.\u202eevil", "org.example harmless", "org.example\nharmless", "harmless",
                "org.1example", "org._example", "org.example-app", "org.exämple", "a".repeat(220) + ".bcd", ".", "..",
                "", "1org.example")) {
            Check.that(!PackageNames.isValid(name), "refused: " + name.replace("\u202e", "<RLO>").replace("\n", "<LF>"));
        }
        Check.that(!PackageNames.isValid(null), "no name");
    }

    /** AOSP's loop only marks a separator, so an empty segment and a trailing dot pass, as on a device. */
    public static void testNamesAndroidAccepts() {
        for (String name : List.of("com.Example_1.app2", "a.b", "a" + ".b".repeat(111), "org..example", "org.example.",
                "a".repeat(219) + ".bcd")) {
            Check.that(PackageNames.isValid(name), "accepted: " + name);
        }
        Check.equal(223, ("a" + ".b".repeat(111)).length(), "the longest name tested is the limit");
    }
}
