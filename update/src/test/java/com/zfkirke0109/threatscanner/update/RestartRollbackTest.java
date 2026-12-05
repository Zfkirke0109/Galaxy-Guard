package com.zfkirke0109.threatscanner.update;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/**
 * Issue 03.3: each step runs in a new JVM that shares only the datastore directory, as an app does across
 * restarts. Rollback and a withheld root rotation must still be rejected.
 */
public class RestartRollbackTest {
    @Rule public TemporaryFolder tmp = new TemporaryFolder();

    @Test
    public void trustedMetadataSurvivesARestart() throws Exception {
        for (String vector : List.of("update_after_restart", "timestamp_rollback", "root_rotation_withheld_after_restart")) {
            Path datastore = tmp.newFolder(vector).toPath();
            List<VectorSteps.Step> steps = VectorSteps.read().stream().filter(s -> s.vector().equals(vector)).toList();
            assertEquals(vector, 2, steps.size());
            for (VectorSteps.Step step : steps) {
                String outcome = runInNewJvm(step, datastore);
                assertTrue(vector + "/" + step.repository() + ": expected " + step.expected() + ", got " + outcome,
                        outcome.startsWith(step.expected()));
            }
        }
    }

    static String runInNewJvm(VectorSteps.Step step, Path datastore) throws IOException, InterruptedException {
        String java = ProcessHandle.current().info().command().orElseThrow();
        Process process = new ProcessBuilder(java, "-cp", System.getProperty("tuf.test.classpath"),
                "-Dtuf.bridge.library=" + System.getProperty("tuf.bridge.library"),
                "-Dtuf.vectors=" + System.getProperty("tuf.vectors"),
                VectorStepMain.class.getName(), step.vector(), Integer.toString(step.number()), datastore.toString())
                .redirectErrorStream(true).start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8).strip();
        assertTrue("step JVM timed out", process.waitFor(120, TimeUnit.SECONDS));
        assertEquals(output, 0, process.exitValue());
        String[] lines = output.split("\n");
        return lines[lines.length - 1];
    }
}
