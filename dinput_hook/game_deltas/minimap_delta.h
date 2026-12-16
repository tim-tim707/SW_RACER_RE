#pragma once

// "Updated Minimaps" (imgui_state.updated_minimaps): single-player race minimaps redrawn by the mod.
//   - Wide radar (hud_mode 2): the track is drawn as vector lines instead of the game's road dots
//     (start markers, rivals and the player stay the game's own dots).
//   - The close radar (hud_mode 3, where rivals become blue crosses) is replaced by a full-course map
//     on the right of the screen, each racer shown as a small copy of their HUD flag sprite.

struct swrObjJdge;

// Inside swrObjJdge_DrawRaceHUD_delta: true when the original must be run with the radar suppressed
// (the full-course map replaces it this frame).
bool minimap_full_course_active(const swrObjJdge *jdge);

// After the original swrObjJdge_DrawRaceHUD: dot_start = numMiniMapPositions before it ran. Builds this
// frame's lines (drawn by the minimap_draw_* layers) and places the full-course map's flags.
void minimap_after_draw_race_hud(swrObjJdge *jdge, int dot_start, bool full_course);

// Just before the game's HUD sprites: the full map's box and course (its flags draw on top).
void minimap_draw_under_sprites(void);
// Just after them, before the HUD text: the radar's lines and markers (over its gradient backing, as
// the game's own radar dots are).
void minimap_draw_over_sprites(void);
// Around the game's HUD text + marker pass (DrawTextEntries): lets its marker dots show the full
// map's start marks.
// Hooks swrText_RenderString, for the race positions' own text size. Before init_hooks.
void minimap_install_hooks(void);
void minimap_text_pass_begin(void);
void minimap_text_pass_end(void);
