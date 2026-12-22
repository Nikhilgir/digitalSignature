/*
 * Example browser integration.
 * The server endpoint /preparePdfForSigning should return raw PDF bytes.
 * The local service returns raw signed PDF bytes.
 * The server endpoint /storeSignedPdf accepts raw application/pdf bytes.
 */
async function signPdfOnClient(pdfId) {
    // 1. Ask your server for original PDF bytes.
    const originalResponse = await fetch("/preparePdfForSigning?id=" +
        encodeURIComponent(pdfId), { credentials: "same-origin" });

    if (!originalResponse.ok) {
        throw new Error("Could not download original PDF from server.");
    }

    const originalPdf = await originalResponse.arrayBuffer();

    // 2. Send original PDF bytes to local signing service.
    const signedResponse = await fetch("http://127.0.0.1:8765/pdf/sign", {
        method: "POST",
        headers: { "Content-Type": "application/pdf" },
        body: originalPdf
    });

    if (!signedResponse.ok) {
        throw new Error("Local signing failed: " + await signedResponse.text());
    }

    const signedPdf = await signedResponse.arrayBuffer();

    // 3. Upload final signed PDF bytes to your server.
    const uploadResponse = await fetch("/storeSignedPdf?id=" +
        encodeURIComponent(pdfId), {
        method: "POST",
        headers: { "Content-Type": "application/pdf" },
        body: signedPdf,
        credentials: "same-origin"
    });

    if (!uploadResponse.ok) {
        throw new Error("Server could not store signed PDF.");
    }

    return await uploadResponse.text();
}
