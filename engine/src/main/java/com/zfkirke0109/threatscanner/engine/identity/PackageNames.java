package com.zfkirke0109.threatscanner.engine.identity;

/**
 * Whether a string is a package name Android would accept for an app: AOSP's
 * {@code FrameworkParsingPackageUtils.validateName} with a separator required and a valid file name, as for a package
 * (read 2026-12-06). Segments of ASCII letters, digits and underscores, each starting with a letter; at least one dot;
 * at most 223 characters; not "." or "..". A name is data the APK declares, so this decides only whether it may be
 * shown or matched, never who published it.
 */
public final class PackageNames {
    /** AOSP {@code FileUtils}' longest file name, which a package name must also fit. */
    public static final int MAX_LENGTH = 223;

    private PackageNames() {}

    public static boolean isValid(String name) {
        if (name == null || name.isEmpty() || name.length() > MAX_LENGTH || name.equals(".") || name.equals("..")) {
            return false;
        }
        boolean separator = false;
        boolean front = true;
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
                front = false;
            } else if (!front && ((c >= '0' && c <= '9') || c == '_')) {
                continue;
            } else if (c == '.') {
                separator = true;
                front = true;
            } else {
                return false;
            }
        }
        return separator;
    }
}
