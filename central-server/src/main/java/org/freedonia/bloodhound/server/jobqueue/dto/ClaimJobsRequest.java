package org.freedonia.bloodhound.server.jobqueue.dto;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;

/**
 * @param maxJobDeadlineSeconds the longest the calling worker will let any job run before it
 *     abandons it (its largest per-module deadline plus its grace period - see the worker's
 *     JobDeadlines). Null from a worker built before per-job deadlines existed. Advisory only:
 *     JobClaimService compares it with bloodhound.jobqueue.max-run-minutes and warns when the
 *     server-side backstop is not comfortably longer. It is never used to decide anything about
 *     a job - the value comes from the worker, and the backstop exists precisely because the
 *     worker is not trusted to police itself.
 */
public record ClaimJobsRequest(@NotBlank String workerId, @Min(1) @Max(20) int capacity, Long maxJobDeadlineSeconds) {}
