"use strict";

const directoryDialog = document.querySelector("[data-directory-picker]");
if (directoryDialog && typeof directoryDialog.showModal === "function") {
    const list = directoryDialog.querySelector("[data-directory-list]");
    const current = directoryDialog.querySelector("[data-directory-current]");
    const status = directoryDialog.querySelector("[data-directory-status]");
    const roots = directoryDialog.querySelector("[data-directory-roots]");
    const parent = directoryDialog.querySelector("[data-directory-parent]");
    const select = directoryDialog.querySelector("[data-directory-select]");
    let input;
    let purpose;
    let listing;
    let pending;

    async function browse(path) {
        pending?.abort();
        const operation = new AbortController();
        pending = operation;
        listing = null;
        parent.disabled = true;
        select.disabled = true;
        current.textContent = path || "Local drives";
        status.textContent = "Loading directories…";
        list.replaceChildren();
        const url = new URL(directoryDialog.dataset.directoryPicker, window.location.href);
        url.searchParams.set("purpose", purpose);
        if (path) url.searchParams.set("path", path);

        try {
            const response = await fetch(url, { signal: operation.signal });
            const result = await response.json().catch(() => null);
            if (operation.signal.aborted) return;
            if (!response.ok || !result) throw new Error(result?.error);

            listing = result;
            current.textContent = result.path || "Local drives";
            parent.disabled = !result.path;
            select.disabled = !result.selectable;
            status.textContent = result.reason || (result.directories.length ? "" : "No subdirectories to show.");
            for (const directory of result.directories) {
                const button = document.createElement("button");
                button.type = "button";
                button.className = "secondary-button";
                button.textContent = directory.name;
                button.addEventListener("click", () => browse(directory.path));
                const row = document.createElement("li");
                row.append(button);
                list.append(row);
            }
        } catch (error) {
            if (operation.signal.aborted) return;
            status.textContent = error.message || "Could not read this directory. Choose a local drive or enter the path manually.";
        }
        current.focus();
    }

    for (const button of document.querySelectorAll("[data-directory-input]")) {
        button.hidden = false;
        button.addEventListener("click", () => {
            input = document.getElementById(button.dataset.directoryInput);
            purpose = button.dataset.directoryPurpose;
            directoryDialog.showModal();
            browse(input.value);
        });
    }
    roots.addEventListener("click", () => browse(""));
    parent.addEventListener("click", () => browse(listing.parent));
    select.addEventListener("click", () => {
        if (!listing?.selectable) return;
        input.value = listing.path;
        directoryDialog.close();
        input.focus();
    });
    directoryDialog.addEventListener("close", () => {
        if (!directoryDialog.open) pending?.abort();
    });
}
