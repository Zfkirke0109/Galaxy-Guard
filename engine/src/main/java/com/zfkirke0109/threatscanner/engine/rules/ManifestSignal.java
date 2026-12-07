package com.zfkirke0109.threatscanner.engine.rules;

import java.util.Collection;
import java.util.EnumSet;
import java.util.Set;

/**
 * The manifest signals a rule may name: each is a component that the app declares and protects with a system
 * permission that only the platform holds, which lets the platform bind to it. Each is common in legitimate apps, so
 * a signal alone is weak evidence, never more than a review.
 */
public enum ManifestSignal {
    /** A service that can read and act on the screen. */
    ACCESSIBILITY_SERVICE("accessibility-service", Component.SERVICE, "android.permission.BIND_ACCESSIBILITY_SERVICE"),
    /** A device administrator receiver. */
    DEVICE_ADMIN("device-admin", Component.RECEIVER, "android.permission.BIND_DEVICE_ADMIN"),
    /** A service that receives every notification. */
    NOTIFICATION_LISTENER("notification-listener", Component.SERVICE, "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"),
    /** A keyboard. */
    INPUT_METHOD("input-method", Component.SERVICE, "android.permission.BIND_INPUT_METHOD"),
    /** A VPN service, which can see network traffic. */
    VPN_SERVICE("vpn-service", Component.SERVICE, "android.permission.BIND_VPN_SERVICE");

    /** The kind of component that carries a signal. */
    public enum Component { SERVICE, RECEIVER }

    /** The name a rule uses. */
    public final String wire;
    /** The kind of component that carries it. */
    public final Component component;
    /** The permission that protects the component. */
    public final String bindPermission;

    ManifestSignal(String wire, Component component, String bindPermission) {
        this.wire = wire;
        this.component = component;
        this.bindPermission = bindPermission;
    }

    /** The signal with exactly this name. */
    public static ManifestSignal of(String wire) {
        for (ManifestSignal signal : values()) {
            if (signal.wire.equals(wire)) return signal;
        }
        throw new IllegalArgumentException("Unknown manifest signal");
    }

    /**
     * Issue 10.5: the signals among an app's components. {@code services} and {@code receivers} hold the permission that
     * protects each declared service and receiver, null for one without. A signal needs its own kind of component, and
     * names are compared exactly: a receiver protected by an accessibility permission is no accessibility service.
     */
    public static Set<ManifestSignal> declaredBy(Collection<String> services, Collection<String> receivers) {
        Set<ManifestSignal> found = EnumSet.noneOf(ManifestSignal.class);
        for (ManifestSignal signal : values()) {
            Collection<String> components = signal.component == Component.SERVICE ? services : receivers;
            if (components.contains(signal.bindPermission)) found.add(signal);
        }
        return found;
    }
}
