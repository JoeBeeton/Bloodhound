package org.freedonia.bloodhound.worker;

import jakarta.annotation.PostConstruct;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.UUID;
import org.freedonia.bloodhound.worker.jobpoll.JobDeadlines;
import org.freedonia.bloodhound.worker.jobpoll.JobLogCaptureInstaller;
import org.freedonia.bloodhound.worker.modules.tls.LegacyTlsProbeSupport;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

@SpringBootApplication
@EnableScheduling
@EnableConfigurationProperties(JobDeadlines.class)
public class WorkerApplication {

    public static void main(String[] args) {
        // Before SpringApplication.run: the JDK freezes its TLS protocol availability the first time
        // any SSL class loads, and Spring's startup does plenty of that. See LegacyTlsProbeSupport.
        LegacyTlsProbeSupport.enableLegacyProtocolProbing();
        SpringApplication.run(WorkerApplication.class, args);
    }

    /**
     * Installing JobLogCaptureInstaller from main() (before SpringApplication.run()) doesn't
     * work: Spring Boot's own LoggingSystem resets/reconfigures the Logback context as part of
     * its early startup, wiping out any appender added before that point - confirmed live
     * (log_output stayed NULL on every attempt despite the installer running). A @PostConstruct
     * bean runs after the application context - and therefore LoggingSystem - has already
     * finished initializing, which is the actual safe point to add a programmatic appender.
     */
    @Component
    static class LogCaptureInstallerBean {
        @PostConstruct
        void install() {
            JobLogCaptureInstaller.install();
        }
    }

    /**
     * How long this worker waits on central-server (in production, on worker-gateway in front of
     * it) for a TCP connect, and then for a response. Before these existed the RestClient had no
     * timeouts at all, so one stalled connection could park the polling thread (claim, result,
     * fail) or the heartbeat thread indefinitely - and since the per-job deadline's failure
     * report goes over this client, a worker trying to report a stuck job could itself get stuck
     * doing it. 30s for the response is generous on purpose: the result POST is ingested
     * synchronously by central-server (findings reconciliation for a large NUCLEI/ZAP result is
     * real database work) and a read timeout there turns a completed scan into a retried one.
     */
    static final Duration CENTRAL_SERVER_CONNECT_TIMEOUT = Duration.ofSeconds(5);
    static final Duration CENTRAL_SERVER_READ_TIMEOUT = Duration.ofSeconds(30);

    /**
     * The JDK HttpClient request factory, named explicitly rather than left to RestClient's
     * classpath auto-detection (which is what it resolved to anyway): the timeouts above have to
     * be set on a concrete factory, and this one supports PATCH, which the heartbeat uses and
     * the HttpURLConnection-based SimpleClientHttpRequestFactory does not.
     */
    @Bean
    public RestClient centralServerClient(
            @Value("${bloodhound.central-server-url}") String baseUrl,
            @Value("${bloodhound.worker.api-key}") String apiKey) {
        return centralServerClient(baseUrl, apiKey, CENTRAL_SERVER_CONNECT_TIMEOUT, CENTRAL_SERVER_READ_TIMEOUT);
    }

    /** The bean above with its timeouts as parameters, so a test can exercise the real configuration against a stalled server without waiting 30 seconds for it. */
    static RestClient centralServerClient(String baseUrl, String apiKey, Duration connectTimeout, Duration readTimeout) {
        JdkClientHttpRequestFactory requestFactory = new JdkClientHttpRequestFactory(
                HttpClient.newBuilder().connectTimeout(connectTimeout).build());
        requestFactory.setReadTimeout(readTimeout);
        return RestClient.builder()
                .requestFactory(requestFactory)
                .baseUrl(baseUrl)
                .defaultHeader("X-Worker-Api-Key", apiKey)
                .build();
    }

    /** Stable for the life of the process; unique enough across replicas to identify a job's owner in claimed_by. */
    @Bean
    public String workerId() {
        String host;
        try {
            host = InetAddress.getLocalHost().getHostName();
        } catch (UnknownHostException e) {
            host = "worker";
        }
        return host + "-" + UUID.randomUUID().toString().substring(0, 8);
    }
}
