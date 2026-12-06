package com.zfkirke0109.threatscanner.engine.rules;

/**
 * The manifest signals a rule may name: each is a component that the app declares and protects with a system
 * permission that only the platform holds, which lets the platform bind to it. Each is common in legitimate apps, so
 * a signal alone is weak evidence, never more than a review.
 */
public enum ManifestSignal {
    /** A service that can read and act on the screen. */
    ACCESSIBILITY_SERVICE("accessibility-service", "android.permission.BIND_ACCESSIBILITY_SERVICE"),
    /** A device administrator receiver. */
    DEVICE_ADMIN("device-admin", "android.permission.BIND_DEVICE_ADMIN"),
    /** A service that receives every notification. */
    NOTIFICATION_LISTENER("notification-listener", "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"),
    /** A keyboard. */
    INPUT_METHOD("input-method", "android.permission.BIND_INPUT_METHOD"),
    /** A VPN service, which can see network traffic. */
    VPN_SERVICE("vpn-service", "android.permission.BIND_VPN_SERVICE");

    /** The name a rule uses. */
    public final String wire;
    /** The permission that protects the component. */
    public final String bindPermission;

    ManifestSignal(String wire, String bindPermission) {
        this.wire = wire;
        this.bindPermission = bindPermission;
    }

    /** The signal with exactly this name. */
    public static ManifestSignal of(String wire) {
        for (ManifestSignal signal : values()) {
            if (signal.wire.equals(wire)) return signal;
        }
        throw new IllegalArgumentException("Unknown manifest signal");
    }
}
