"use strict";

function sendUpload(form, file, notice, updateProgress) {
    return new Promise(resolve => {
        const upload = new XMLHttpRequest();
        const url = new URL(form.action);
        url.searchParams.set("name", file.name);

        upload.upload.addEventListener("progress", event => {
            if (event.lengthComputable && event.total > 0) {
                updateProgress(event.loaded / event.total, "Uploading");
            }
        });
        upload.upload.addEventListener("load", () => updateProgress(1, "Saving"));
        upload.addEventListener("load", () => {
            if (upload.status === 201 && upload.response?.next) {
                resolve({ next: upload.response.next });
            } else {
                resolve({
                    status: upload.status,
                    error: upload.response?.error || `Upload failed (HTTP ${upload.status}).`,
                });
            }
        });
        upload.addEventListener("error", () => resolve({
            status: 0, error: "The connection dropped. Check your network and try again.",
        }));
        upload.addEventListener("abort", () => resolve({ status: 0, error: "Upload canceled." }));

        upload.open("POST", url);
        upload.responseType = "json";
        upload.setRequestHeader("X-Upload-Mode", "raw");
        upload.setRequestHeader("X-Upload-Notice", notice);
        upload.setRequestHeader("X-CSRF-Token", form.elements.csrf_token.value);
        upload.setRequestHeader("Content-Type", "application/octet-stream");
        upload.send(file);
    });
}

const uploadForm = document.querySelector("[data-upload]");
if (uploadForm && window.XMLHttpRequest) {
    uploadForm.addEventListener("submit", async event => {
        const picker = uploadForm.elements.file;
        const files = Array.from(picker.files);
        if (!files.length) return;
        event.preventDefault();

        const submit = uploadForm.querySelector("button[type=submit]");
        if (submit.disabled) return;
        const progressBox = uploadForm.querySelector("[data-upload-progress]");
        const progress = progressBox.querySelector("progress");
        const status = progressBox.querySelector("[data-upload-status]");
        const errorBox = uploadForm.querySelector("[data-upload-error]");
        const summary = errorBox.querySelector("[data-upload-summary]");
        const failures = errorBox.querySelector("[data-upload-failures]");
        const totalSize = files.reduce((size, file) => size + Math.max(file.size, 1), 0);
        let completedSize = 0;
        let uploaded = 0;
        let attempted = 0;
        let next;

        submit.disabled = true;
        picker.disabled = true;
        errorBox.hidden = true;
        failures.replaceChildren();
        progress.value = 0;
        progressBox.hidden = false;

        for (const file of files) {
            attempted += 1;
            const size = Math.max(file.size, 1);
            const updateProgress = (fraction, phase) => {
                const percent = Math.floor(100 * (completedSize + size * fraction) / totalSize);
                progress.value = percent;
                status.textContent = `${phase} ${attempted} of ${files.length} · ${file.name} (${percent}% overall)`;
            };
            const showSuccess = attempted === files.length && uploaded === attempted - 1;
            const notice = showSuccess ? (files.length === 1 ? "single" : "multiple") : "none";
            updateProgress(0, "Uploading");
            const result = await sendUpload(uploadForm, file, notice, updateProgress);
            completedSize += size;
            if (result.next) {
                next = result.next;
                uploaded += 1;
                continue;
            }

            const failure = document.createElement("li");
            failure.textContent = `${file.name} — ${result.error}`;
            failures.append(failure);
            if ([0, 401, 403, 404, 507].includes(result.status)) break;
        }

        if (uploaded === files.length) {
            window.location.assign(next);
            return;
        }
        summary.textContent = `Uploaded ${uploaded} of ${files.length} files.`;
        if (attempted < files.length) {
            summary.textContent += " The remaining files were not sent.";
        }
        errorBox.hidden = false;
        progressBox.hidden = true;
        picker.value = "";
        picker.disabled = false;
        submit.disabled = false;
    });
}

const liveStatus = document.querySelector("[data-live-status]");
const refreshUrl = liveStatus?.dataset.liveStatus || document.body.dataset.presence;
if (refreshUrl) {
    async function refresh() {
        if (!document.hidden) {
            try {
                const response = await fetch(refreshUrl, { cache: "no-store" });
                if ([401, 403].includes(response.status)) return;
                if (liveStatus && response.ok) liveStatus.innerHTML = await response.text();
            } catch {
                // Retry after a temporary connection loss.
            }
        }
        setTimeout(refresh, liveStatus ? 10000 : 45000);
    }
    setTimeout(refresh, liveStatus ? 10000 : 45000);
}
