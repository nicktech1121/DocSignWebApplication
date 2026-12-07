

package com.docsign.web.web;

import com.docsign.DocSignCore;
import com.docsign.web.domain.SigningService;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/** Signing: employees only (see SecurityConfig). The document is returned at once and never kept on the server. */
@Controller
public class SignController {

    private static final Logger log = LoggerFactory.getLogger(SignController.class);
    private static final DateTimeFormatter UTC_ISO =
            DateTimeFormatter.ISO_OFFSET_DATE_TIME.withZone(ZoneOffset.UTC);

    private final SigningService signing;

    public SignController(SigningService signing) {
        this.signing = signing;
    }

    @GetMapping("/sign")
    String form() {
        return "sign";
    }

    @PostMapping("/sign")
    ResponseEntity<byte[]> sign(@RequestParam("file") MultipartFile file,
                                Authentication auth,
                                RedirectAttributes redirect) throws IOException {
        if (auth == null || !auth.isAuthenticated() || auth.getName() == null || auth.getName().isBlank()) {
            redirect.addFlashAttribute("error", "Authentification requise pour signer un document.");
            return ResponseEntity.status(HttpStatus.SEE_OTHER).location(URI.create("/login")).build();
        }
        if (file == null || file.isEmpty()) {
            redirect.addFlashAttribute("error", "Veuillez sélectionner un fichier non vide à signer.");
            return ResponseEntity.status(HttpStatus.SEE_OTHER).location(URI.create("/sign")).build();
        }

        try {
            byte[] content = file.getBytes();
            SigningService.Output o = signing.sign(content, file.getOriginalFilename(), auth.getName());
            String digestHex = DocSignCore.sha256Hex(o.content());
            String signedAtUtc = o.entry().getSignedAt() != null
                    ? UTC_ISO.format(o.entry().getSignedAt().atOffset(ZoneOffset.UTC))
                    : "";

            log.info("Document signed: ref={} kind={} by={} size={}", o.entry().getRef(), o.entry().getKind(),
                    auth.getName(), file.getSize()); // never the content, never the file name
            ContentDisposition cd = ContentDisposition.attachment()
                    .filename(o.suggestedFileName(), StandardCharsets.UTF_8).build();
            return ResponseEntity.ok()
                    .header(HttpHeaders.CONTENT_DISPOSITION, cd.toString())
                    .header("X-Content-Type-Options", "nosniff")
                    .header("Cache-Control", "no-store")
                    .header("X-DocSign-Reference", o.entry().getRef())
                    .header("X-DocSign-Sha256", digestHex)
                    .header("X-DocSign-Signed-At", signedAtUtc)
                    .contentType(MediaType.parseMediaType(o.contentType()))
                    .body(o.content());
        } catch (SigningService.SigningException e) {
            log.warn("Signing failed for user {}: {}", auth.getName(), e.getMessage(), e.getCause());
            redirect.addFlashAttribute("error", e.getMessage());
            return ResponseEntity.status(HttpStatus.SEE_OTHER).location(URI.create("/sign")).build();
        }
    }
}