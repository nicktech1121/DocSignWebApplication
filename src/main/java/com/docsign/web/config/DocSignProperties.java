package com.docsign.web.config;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

/** Settings under the "docsign." prefix (environment variables: DOCSIGN_KEYSTORE_PATH, ...). */
@ConfigurationProperties(prefix = "docsign")
public class DocSignProperties {

    /** PKCS#12 file holding the organisation's private key and certificate. */
    private Path keystorePath;
    private String keystorePassword = "";
    private String keystoreAlias = "";
    /** Previous certificates of the organisation (after a key renewal): documents signed with them stay valid. */
    private List<Path> extraTrustedCertificates = new ArrayList<>();
    /** 32 random bytes in Base64: encrypts the authenticator secrets in the database. */
    private String dataKey = "";
    private String organisationName = "Mon organisation";
    private int maxUploadMb = 20;
    private int maxLoginFailures = 5;
    private int lockMinutes = 15;
    private int verifyPerMinute = 20;
    private String bootstrapAdminUsername = "admin";
    private String bootstrapAdminPassword = "";

    public Path getKeystorePath() { return keystorePath; }
    public void setKeystorePath(Path keystorePath) { this.keystorePath = keystorePath; }
    public String getKeystorePassword() { return keystorePassword; }
    public void setKeystorePassword(String keystorePassword) { this.keystorePassword = keystorePassword; }
    public String getKeystoreAlias() { return keystoreAlias; }
    public void setKeystoreAlias(String keystoreAlias) { this.keystoreAlias = keystoreAlias; }
    public List<Path> getExtraTrustedCertificates() { return extraTrustedCertificates; }
    public void setExtraTrustedCertificates(List<Path> v) { this.extraTrustedCertificates = v; }
    public String getDataKey() { return dataKey; }
    public void setDataKey(String dataKey) { this.dataKey = dataKey; }
    public String getOrganisationName() { return organisationName; }
    public void setOrganisationName(String organisationName) { this.organisationName = organisationName; }
    public int getMaxUploadMb() { return maxUploadMb; }
    public void setMaxUploadMb(int maxUploadMb) { this.maxUploadMb = maxUploadMb; }
    public int getMaxLoginFailures() { return maxLoginFailures; }
    public void setMaxLoginFailures(int v) { this.maxLoginFailures = v; }
    public int getLockMinutes() { return lockMinutes; }
    public void setLockMinutes(int lockMinutes) { this.lockMinutes = lockMinutes; }
    public int getVerifyPerMinute() { return verifyPerMinute; }
    public void setVerifyPerMinute(int verifyPerMinute) { this.verifyPerMinute = verifyPerMinute; }
    public String getBootstrapAdminUsername() { return bootstrapAdminUsername; }
    public void setBootstrapAdminUsername(String v) { this.bootstrapAdminUsername = v; }
    public String getBootstrapAdminPassword() { return bootstrapAdminPassword; }
    public void setBootstrapAdminPassword(String v) { this.bootstrapAdminPassword = v; }
}
