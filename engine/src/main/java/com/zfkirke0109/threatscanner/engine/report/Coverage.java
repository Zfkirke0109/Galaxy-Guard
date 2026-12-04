package com.zfkirke0109.threatscanner.engine.report;

/** How much of the selected scope the completed checks covered. */
public enum Coverage {
    /** Every byte of every unit in scope was read and checked. */
    COMPLETE,
    /** Some units were checked and others were skipped; findings from checked units are kept. */
    PARTIAL,
    /** The check did not complete; no digest verdict exists. */
    INCOMPLETE
}
