

package com.docsign.web.web;

import com.docsign.DocSignCore;
import java.math.BigInteger;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HexFormat;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

/** Public pages: home, the organisation's certificate (so that anybody can check its fingerprint). */
@Controller
public class HomeController {

    private static final DateTimeFormatter GMT_FORMAT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.S 'GMT'").withZone(ZoneOffset.UTC);

    private final DocSignCore.OrgIdentity identity;

    public HomeController(DocSignCore.OrgIdentity identity) {
        this.identity = identity;
    }

    @GetMapping("/")
    String index() {
        return "index";
    }

    @GetMapping("/login")
    String login() {
        return "login";
    }

    @GetMapping("/certificate")
    String certificate(Model model) {
        X509Certificate leaf = identity.leaf();
        Instant now = Instant.now();
        Instant notBefore = leaf.getNotBefore().toInstant();
        Instant notAfter = leaf.getNotAfter().toInstant();

        model.addAttribute("subject", identity.commonName());
        model.addAttribute("issuer", leaf.getIssuerX500Principal().getName());
        model.addAttribute("serialNumber", formatSerial(leaf.getSerialNumber()));
        model.addAttribute("algorithm", describeAlgorithm(leaf));
        model.addAttribute("fingerprint", identity.sha256Fingerprint());
        model.addAttribute("validFrom", GMT_FORMAT.format(notBefore));
        model.addAttribute("validUntil", GMT_FORMAT.format(notAfter));
        model.addAttribute("expired", notAfter.isBefore(now) || notBefore.isAfter(now));
        return "certificate";
    }

    @GetMapping("/certificate.pem")
    ResponseEntity<String> pem() {
        ContentDisposition cd = ContentDisposition.attachment().filename("certificat-organisation.pem").build();
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, cd.toString())
                .header("X-Content-Type-Options", "nosniff")
                .contentType(MediaType.TEXT_PLAIN)
                .body(identity.pem());
    }

    private static String formatSerial(BigInteger serial) {
        if (serial == null) return "";
        byte[] bytes = serial.toByteArray();
        return HexFormat.ofDelimiter(":").withUpperCase().formatHex(bytes);
    }

    private static String describeAlgorithm(X509Certificate cert) {
        var pub = cert.getPublicKey();
        String keyInfo;
        if (pub instanceof ECPublicKey ec) {
            keyInfo = "ECDSA-" + ec.getParams().getOrder().bitLength();
        } else if (pub instanceof RSAPublicKey rsa) {
            keyInfo = "RSA-" + rsa.getModulus().bitLength();
        } else {
            keyInfo = pub.getAlgorithm();
        }
        return keyInfo + " (" + cert.getSigAlgName() + ")";
    }
}