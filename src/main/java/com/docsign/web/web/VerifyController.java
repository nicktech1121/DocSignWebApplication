

package com.docsign.web.web;

import com.docsign.web.domain.DocKind;
import com.docsign.web.domain.VerificationService;
import java.io.IOException;
import java.util.regex.Pattern;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

/** Public verification: open to everybody, nothing is stored. */
@Controller
public class VerifyController {

    private static final Pattern REF_PATTERN = Pattern.compile("^[A-Za-z0-9]{4,32}$");

    private final VerificationService verification;

    public VerifyController(VerificationService verification) {
        this.verification = verification;
    }

    @GetMapping("/verify")
    String form() {
        return "verify";
    }

    @PostMapping("/verify/pdf")
    String verifyPdf(@RequestParam("file") MultipartFile file, Model model) throws IOException {
        if (file == null || file.isEmpty()) return fail(model, "Choisissez un fichier PDF.");
        model.addAttribute("result", ResultView.of(verification.verifyPdf(file.getBytes())));
        return "verify-result";
    }

    @PostMapping("/verify/detached")
    String verifyDetached(@RequestParam("file") MultipartFile file, @RequestParam("signature") MultipartFile signature,
                          Model model) throws IOException {
        if (file == null || file.isEmpty() || signature == null || signature.isEmpty()) {
            return fail(model, "Choisissez le document ET son fichier .sig.");
        }
        if (signature.getSize() > 200_000) return fail(model, "Ce fichier .sig est trop volumineux.");
        model.addAttribute("result", ResultView.of(verification.verifyDetached(file.getBytes(), signature.getBytes())));
        return "verify-result";
    }

    /** Target of the link/QR code printed on documents: shows what the registry says, without private data. */
    @GetMapping("/v/{ref}")
    String byReference(@PathVariable String ref, Model model) {
        if (ref == null || !REF_PATTERN.matcher(ref).matches()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        var found = verification.lookup(ref).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
        model.addAttribute("ref", found.ref());
        model.addAttribute("orgCode", found.orgCode());
        model.addAttribute("orgName", found.orgName());
        model.addAttribute("kind", found.kind() == DocKind.PDF
                ? "PDF signé / Signed PDF"
                : "Signature séparée (.sig) / Detached signature");
        model.addAttribute("signedAt", Dates.format(found.signedAt()));
        model.addAttribute("revoked", found.revoked());
        model.addAttribute("revokedAt", Dates.format(found.revokedAt()));
        return "record";
    }

    private static String fail(Model model, String message) {
        model.addAttribute("message", message);
        return "problem";
    }
}