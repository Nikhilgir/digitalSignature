# Local Signing Service — Java 8 / ePass2003 / Dummy Test Mode

This standalone Java HTTP service does not require Tomcat.

## Dummy mode: test without USB token

Dummy mode generates a temporary 2048-bit RSA key pair and a self-signed test certificate in memory. It signs PDFs through the same PDFBox + CMS flow, but does not access the PKCS#11 DLL or ePass2003.

**The dummy certificate is not a trusted identity and must never be used for real documents.** Adobe may report the signer as unknown/untrusted. The important test is whether the signature integrity validates and the document has not been modified.

### Requirements

- Full JDK 8 (64-bit recommended)
- Apache Ant
- JAR dependencies listed below in `lib/`

### Libraries

Place these JARs in `lib/`:

- `pdfbox-2.0.30.jar`
- `fontbox-2.0.30.jar`
- `commons-logging-1.2.jar`
- `bcprov-jdk15on-1.70.jar`
- `bcpkix-jdk15on-1.70.jar`
- `bcutil-jdk15on-1.70.jar`

### Build

```bat
ant clean jar
```

### Run without token

```bat
java -Dsigning.mode=dummy -Dsigning.allowedOrigin=http://localhost:8080 -cp "dist\LocalSigningService.jar;lib\*" com.signing.Main
```

```cmd
py -m http.server 8080
```

Or run `test-dummy-mode.bat` after building.

### Test endpoints

Health check:

```text
http://127.0.0.1:8765/health
```

Dummy sample PDF:

```text
http://127.0.0.1:8765/demo/sample.pdf
```

Sign a PDF with curl (Windows CMD):

```bat
curl -X POST -H "Origin: http://localhost:8080" -H "Content-Type: application/pdf" --data-binary "@dummy-test.pdf" http://127.0.0.1:8765/pdf/sign --output signed-test.pdf
```

First download the sample PDF from `/demo/sample.pdf` and save it as `dummy-test.pdf`.

### Browser test

```javascript
async function testDummySigning() {
    const pdfResponse = await fetch(
        "http://127.0.0.1:8765/demo/sample.pdf"
    );
    if (!pdfResponse.ok) throw new Error("Cannot get demo PDF");

    const pdfBytes = await pdfResponse.arrayBuffer();

    const signResponse = await fetch(
        "http://127.0.0.1:8765/pdf/sign",
        {
            method: "POST",
            headers: { "Content-Type": "application/pdf" },
            body: pdfBytes
        }
    );

    if (!signResponse.ok) {
        throw new Error(await signResponse.text());
    }

    const signedBytes = await signResponse.blob();
    const url = URL.createObjectURL(signedBytes);
    const a = document.createElement("a");
    a.href = url;
    a.download = "dummy-signed.pdf";
    a.click();
    URL.revokeObjectURL(url);
}
```

Run the page from the exact origin configured in `signing.allowedOrigin`. Browsers may apply local-network permission restrictions to website-to-localhost requests.

## Real token mode

Default mode is real ePass2003 mode. Configure `config/pkcs11.cfg` with the correct installed PKCS#11 DLL and run:

```bat
java -Dsigning.allowedOrigin=https://your-real-site.example -cp "dist\LocalSigningService.jar;lib\*" com.signing.Main
```

The service asks for the PIN in a local desktop dialog.

## Security and limitations

- Binds only to `127.0.0.1`.
- Allows only one exact configured Origin. Origin checking is not authentication; production needs a per-install authentication/challenge mechanism, replay protection, request validation and secure local transport design.
- Dummy mode is for development only. Never enable it for production or real signing.
- The sample signature is invisible; visible signature appearance is not implemented.
- The sample supports RSA (`SHA256withRSA`), not EC-only certificates.
- Server must independently verify every returned PDF, certificate chain, revocation and authorization before accepting it.
- Confirm the actual ePass2003 PKCS#11 DLL, bitness, slot and token behavior on the target computer.
