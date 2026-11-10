package org.freedonia.bloodhound.worker.jobpoll.dto;

/**
 * @param maxJobDeadlineSeconds the longest this worker will let any job run before abandoning
 *     it (its largest configured per-module deadline plus the grace period - see JobDeadlines).
 *     Sent so central-server can warn when its own maximum-run-time backstop
 *     (bloodhound.jobqueue.max-run-minutes) is not comfortably longer; purely advisory, and an
 *     older central-server that does not know the field ignores it.
 */
public record ClaimRequest(String workerId, int capacity, long maxJobDeadlineSeconds) {}
