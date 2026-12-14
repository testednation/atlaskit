---
name: neo-atlaskit-gitlab-release
description: "Publish an AtlasKit GitLab release on ibay770/atlaskit for an existing tag by uploading the portable ZIP and standalone x64/x86 EXEs, attaching all 3 Package Release Assets links with SHA-256 notes, and verifying the live release page."
tools: browseros-neo
---

## Steps
1. Call the mark_skill_run tool with name: neo-atlaskit-gitlab-release so this run is recorded.
2. Open https://gitlab.com/ibay770/atlaskit/-/releases/new with browser.open(url).
3. Call page.snapshot({ mode: 'interactive', depth: 8 }), click the "Tag name (required)" button, snapshot with depth: 11, and click the target v<ver> tag option/menuitem.
4. Fill the "Release title" textbox with page.fill(titleRef, "AtlasKit <ver>").
5. Upload AtlasKit-<ver>.zip, AtlasKit-<ver>-x64.exe, and AtlasKit-<ver>-x86.exe sequentially by clicking "Attach a file or image" with page.click(attachRef), calling page.upload(null, [filePath]), and polling document.querySelector('textarea')?.value via page.evaluateInPage until each (/uploads/<hash>/<filename>) appears.
6. Fill the formatted Markdown release notes (changelog highlights + Downloads & SHA-256 table) into the "Release notes" textbox with page.fill(notesRef, notes).
7. Click "Add another link" twice (3 asset rows total), fill each full URL (https://gitlab.com/ibay770/atlaskit/uploads/<hash>/<filename>) and Link title via page.fill, select Type "Package" via page.selectOption(typeRef, 'Package') on all 3 rows, and click "Create release".
8. Wait for "AtlasKit-<ver>.zip (Portable" with page.waitForText, verify the live release URL and contents with page.info() and page.read(), and close the tab with page.close().

## Learned from past runs
- GitLab's Tag name button is labeled "Tag name (required)"; its dropdown popover renders near the bottom of the DOM, so snapshot with depth >= 11 after clicking it.
- AtlasKit binaries/zip are small (~1.3-2.5 MB each), so all 3 upload cleanly within a single run call (timeout 58000ms).
- When reading textarea.value via page.evaluateInPage, always coerce `(res && res.value !== undefined) ? String(res.value) : ""` because an empty string `res.value === ""` is falsy.
- Poll document.querySelector('textarea')?.value via page.evaluateInPage instead of page.waitForText to detect completed /uploads/<hash>/<filename> attachments.
