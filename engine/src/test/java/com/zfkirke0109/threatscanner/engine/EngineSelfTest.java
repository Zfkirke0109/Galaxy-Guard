package com.zfkirke0109.threatscanner.engine;

import com.zfkirke0109.threatscanner.engine.archive.ArchiveBudgetTest;
import com.zfkirke0109.threatscanner.engine.archive.ArchiveScanTest;
import com.zfkirke0109.threatscanner.engine.identity.PackageIdentityTest;
import com.zfkirke0109.threatscanner.engine.identity.PackageNamesTest;
import com.zfkirke0109.threatscanner.engine.identity.SignerSetTest;
import com.zfkirke0109.threatscanner.engine.policy.EvidencePolicyTableTest;
import com.zfkirke0109.threatscanner.engine.rules.RuleSetTest;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;

/**
 * Dependency-free runner for every engine suite. Gradle's JUnit task is disabled for :engine, so each
 * suite must be listed here; tests/test_reference.py fails when a *Test.java file is missing.
 */
public final class EngineSelfTest {
    static final Class<?>[] SUITES = {
        DigestScannerTest.class,
        PackageScanTest.class,
        PackageRulesTest.class,
        ScanReportTest.class,
        SignerSetTest.class,
        PackageIdentityTest.class,
        PackageNamesTest.class,
        EvidencePolicyTableTest.class,
        RuleSetTest.class,
        ArchiveBudgetTest.class,
        ArchiveScanTest.class,
        FolderReportTest.class,
    };

    private EngineSelfTest() {}

    public static void main(String[] args) throws Exception {
        List<String> failures = new ArrayList<>();
        int tests = 0;
        for (Class<?> suite : SUITES) {
            Method[] methods = suite.getDeclaredMethods();
            Arrays.sort(methods, Comparator.comparing(Method::getName));
            for (Method method : methods) {
                if (!method.getName().startsWith("test") || method.getParameterCount() != 0
                        || !Modifier.isStatic(method.getModifiers()) || !Modifier.isPublic(method.getModifiers())) {
                    continue;
                }
                tests++;
                try {
                    method.invoke(null);
                } catch (InvocationTargetException ex) {
                    Throwable cause = ex.getCause();
                    failures.add(suite.getSimpleName() + "." + method.getName() + ": " + cause);
                    cause.printStackTrace();
                }
            }
        }
        if (!failures.isEmpty()) {
            System.out.println(failures.size() + " of " + tests + " engine tests failed:");
            failures.forEach(f -> System.out.println("  " + f));
            System.exit(1);
        }
        System.out.println(Check.passed + " Java engine checks passed in " + tests + " tests");
    }
}
