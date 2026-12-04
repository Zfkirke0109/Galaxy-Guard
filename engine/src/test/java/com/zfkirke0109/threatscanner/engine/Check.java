package com.zfkirke0109.threatscanner.engine;

import java.util.Objects;

/** Dependency-free assertions so tools/verify.py can compile the engine tests with javac alone. */
public final class Check {
    static int passed;

    private Check() {}

    public interface Task { void run() throws Exception; }

    public static void that(boolean ok, String what) {
        if (!ok) throw new AssertionError("Failed: " + what);
        passed++;
    }

    public static void equal(Object expected, Object actual, String what) {
        if (!Objects.equals(expected, actual)) {
            throw new AssertionError("Failed: " + what + " expected <" + expected + "> but was <" + actual + ">");
        }
        passed++;
    }

    public static <T extends Throwable> T fails(Class<T> kind, Task task) throws Exception {
        try {
            task.run();
        } catch (Throwable ex) {
            if (!kind.isInstance(ex)) {
                throw new AssertionError("Expected " + kind.getSimpleName() + " but got " + ex, ex);
            }
            passed++;
            return kind.cast(ex);
        }
        throw new AssertionError("Expected " + kind.getSimpleName());
    }
}
