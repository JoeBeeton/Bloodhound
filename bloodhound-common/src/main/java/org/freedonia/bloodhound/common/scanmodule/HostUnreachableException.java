package org.freedonia.bloodhound.common.scanmodule;

/**
 * Signals that a scan module found nothing to scan at the target host: its name does not resolve,
 * or (the web modules: exposure checks, nuclei, ZAP) nothing answered over HTTPS or HTTP. As
 * opposed to the module itself going wrong (crash, tool error, bad response). Kept distinct
 * from the plain {@link ScanModuleException} so the worker's job-reporting path can flag
 * this outcome to central-server without parsing error text - an unreachable host is a
 * correct scan result, not a failure, and central-server uses this signal to avoid
 * counting it toward a scan run's PARTIAL_FAILURE status.
 */
public class HostUnreachableException extends ScanModuleException {

    public HostUnreachableException(String message) {
        super(message);
    }

    public HostUnreachableException(String message, Throwable cause) {
        super(message, cause);
    }
}
