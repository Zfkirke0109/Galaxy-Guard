package com.zfkirke0109.threatscanner.update;

import java.nio.file.Path;

/** Runs one vector step in its own JVM: {@code VectorStepMain <vector> <step> <datastore>}. */
public final class VectorStepMain {
    private VectorStepMain() {}

    public static void main(String[] args) throws Exception {
        VectorSteps.loadLibrary();
        VectorSteps.Step step = VectorSteps.find(args[0], Integer.parseInt(args[1]));
        System.out.println(VectorSteps.run(step, Path.of(args[2])));
    }
}
