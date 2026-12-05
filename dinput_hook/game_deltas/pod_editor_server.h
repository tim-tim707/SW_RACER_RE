#pragma once
//
// The pod editor's local server. Browsers won't let a page write into Program Files (where Steam
// puts the game), so the mod serves tools/pod_editor/pod_editor.html itself, on 127.0.0.1 only, and
// the page's "Build & install" sends the built files back to it; the mod writes them into the
// workspace (pod_workspace(), "SWEP1R Pod Editor" next to dinput.dll by default) and reloads the edits.
//
//   GET  /                     the editor (pod_editor.html and bake.js, embedded in the dll)
//   GET  /api/status           {"workspace": "<path>"}
//   GET  /api/modelblock       the workspace's out_modelblock.bin (the stock models)
//   PUT  /api/file?path=<p>    write one built file; <p> is replacement_models/<id>.bin|.hash,
//                              pod_edits/<Pod>.json or pod_edits/source/<Pod>.json
//   POST /api/reload           reload the edits and replacement models (next frame)
//
// The API answers only the page it served: the Host must be the server's own address and the
// request must carry X-Pod-Editor (which another site can't send here without a CORS preflight,
// which the server refuses).
//
// [pod_edits] server=0 in SW_RACER_RE.ini turns it off; server_port picks the port (27150).
//
#include <filesystem>
#include <string>

// The folder dinput.dll was loaded from (the game folder), or empty if Windows can't say.
std::filesystem::path pod_editor_dll_dir();

void pod_editor_server_start();
// The editor's address, or "" when the server isn't running.
std::string pod_editor_server_url();
// Opens the editor in the default browser.
void pod_editor_server_open();
// True once after a build asked for a reload (main thread, once per frame).
bool pod_editor_server_take_reload();
// The last thing the server did, for the panel ("" if nothing yet).
std::string pod_editor_server_status();
