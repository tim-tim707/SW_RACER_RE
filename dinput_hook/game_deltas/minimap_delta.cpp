#include <glad/glad.h>

#include "minimap_delta.h"

#include <windows.h>
#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <vector>

extern "C" {
#include <macros.h>
#include <Swr/swrSprite.h>
#include <Swr/swrText.h>
#include <Swr/swrObj.h>
#include <globals.h>
void hook_function(const char *function_name, uint32_t original_address, uint8_t *hook_address);
extern FILE *hook_log;
}

#include "../hook_helper.h"
#include "../imgui_utils.h"// imgui_state.updated_minimaps
#include "../ui_transform.h"// ui_enabled / ui_sprite_scale / ui_center_offset_px / ui_hud_marker_mode

// The game's radar layout (swrObjJdge_DrawRaceHUD): world offsets within +/-range of the camera map to
// +/-25 design units around (-swrObjJdge_minimapAnchorX, 82); 1500 world units for the wide radar.
#define RADAR_HALF 25.0f
#define RADAR_CY 82.0f
#define RADAR_RANGE 1500.0f

// Full-course map: a box on the right of the 320x240 sprite design space (right-anchored to the real
// screen edge like the rival-gap strip), the course fitted inside it, north up.
#define FULLMAP_X0 232.0f
#define FULLMAP_X1 312.0f
#define FULLMAP_Y0 64.0f // between the lap / position HUD and the speedometer at the right
#define FULLMAP_Y1 154.0f// 90 tall
#define ROAD_W 1.2f      // road width, design units
// The radar's gradient backing (sprite 25): x 232..294.5 (the dots' centre 264 at x = 0), y 60..122.5.
#define RADAR_BOX_X0 (-32.0f)
#define RADAR_BOX_X1 30.5f
#define RADAR_BOX_Y0 60.0f
#define RADAR_BOX_Y1 122.5f
#define FULLMAP_FLAG_DIM 0.27f   // rival flag scale
#define FULLMAP_PLAYER_DIM 0.36f // the player's own flag
#define FULLMAP_NUMBER_SCALE 0.8f// position numbers, x the HUD text size
#define FULLMAP_DIGIT_STEP 0.7f  // digit spacing in a two-digit number, x the glyph advance

#define SPLINE_SAMPLES 12// line pieces per spline segment


typedef void(__cdecl *sprite_setpos_t)(short, short, short);
typedef void(__cdecl *sprite_setdim_t)(short, float, float);
typedef void(__cdecl *sprite_setvisible_t)(short, int);
typedef void(__cdecl *sprite_setcolor_t)(short, int, int, int, int);
typedef void(__cdecl *text_entry1_t)(int, int, int, int, int, int, char *);
typedef int(__cdecl *add_minimap_dot_t)(char, short, short);
// The game's minimap marker types (RenderMiniMapDotsAndCrosses): 0 road dot, 1 start mark (cyan
// dot), 2 rival dot, 3 / 4 crosses.
#define MINIMAP_DOT_START 1
typedef float(__cdecl *pause_scroll_t)(void);

struct Seg {
    float x0, y0, x1, y1;
};

// The course as world-space (x,y) line pieces, rebuilt when the race spline changes.
static const swrSpline *g_seg_spline = nullptr;
static uint32_t g_seg_points = 0;
static std::vector<Seg> g_world;
static float g_min_x, g_min_y, g_max_x, g_max_y;

// The last built map's lines in sprite design space (320x240), and how to take them to pixels. Kept
// until the next build: the game only runs DrawRaceHUD on logic ticks, and frames rendered between
// ticks must show the same map (as the mod already does for the game's own HUD dots and text).
static std::vector<Seg> g_frame_segs;

static ULONGLONG g_frame_built_ms = 0;
// Full map: start line as a short line across the track.

static bool g_frame_right_anchored = false;// full map: right-edge anchored like the gap strip
static float g_frame_alpha = 0.0f;
static bool g_frame_backing = false;// full map: dark panel behind the course
static bool g_frame_valid = false;

static bool updated_minimaps_on() {
    return imgui_state.updated_minimaps && numLocalPlayers == 1;
}

static void build_world_segments(const swrSpline *spline) {
    g_world.clear();
    g_seg_spline = spline;
    g_seg_points = spline->num_control_points;
    const swrSplineControlPoint *cp = spline->control_points;
    const uint32_t n = spline->num_control_points;
    auto next_of = [&](uint32_t i, int branch) -> int {
        if (i >= n || cp[i].next_count == 0)
            return -1;
        const int b = branch < cp[i].next_count ? branch : 0;
        const int nx = b == 0 ? cp[i].next1 : cp[i].next2;
        return nx < (int) n ? nx : -1;
    };
    for (uint32_t i = 0; i < n; i++) {
        for (int branch = 0; branch < (int) cp[i].next_count && branch < 2; branch++) {
            const int j = next_of(i, branch);
            if (j < 0)
                continue;
            float px = 0.0f, py = 0.0f;
            for (int k = 0; k <= SPLINE_SAMPLES; k++) {
                const float t = (float) k / SPLINE_SAMPLES, u = 1.0f - t;
                float x, y;
                if (spline->type == SPLINE_TYPE_BSPLINE) {
                    // Uniform cubic B-spline over i, j and the two nodes after j.
                    const int j2 = next_of((uint32_t) j, 0),
                              j3 = j2 >= 0 ? next_of((uint32_t) j2, 0) : -1;
                    if (j2 < 0 || j3 < 0)
                        break;
                    const float b0 = u * u * u / 6.0f, b1 = (3 * t * t * t - 6 * t * t + 4) / 6.0f,
                                b2 = (-3 * t * t * t + 3 * t * t + 3 * t + 1) / 6.0f,
                                b3 = t * t * t / 6.0f;
                    x = b0 * cp[i].position.x + b1 * cp[j].position.x + b2 * cp[j2].position.x +
                        b3 * cp[j3].position.x;
                    y = b0 * cp[i].position.y + b1 * cp[j].position.y + b2 * cp[j2].position.y +
                        b3 * cp[j3].position.y;
                } else {
                    // Bezier: this node, its out-handle, the next node's in-handle, the next node
                    // (swrSpline_Interpolate).
                    const float b0 = u * u * u, b1 = 3 * u * u * t, b2 = 3 * u * t * t,
                                b3 = t * t * t;
                    x = b0 * cp[i].position.x + b1 * cp[i].handle2.x + b2 * cp[j].handle1.x +
                        b3 * cp[j].position.x;
                    y = b0 * cp[i].position.y + b1 * cp[i].handle2.y + b2 * cp[j].handle1.y +
                        b3 * cp[j].position.y;
                }
                if (k > 0)
                    g_world.push_back({px, py, x, y});
                px = x;
                py = y;
            }
        }
    }
    g_min_x = g_min_y = 1e30f;
    g_max_x = g_max_y = -1e30f;
    for (const Seg &s: g_world) {
        g_min_x = std::min({g_min_x, s.x0, s.x1});
        g_max_x = std::max({g_max_x, s.x0, s.x1});
        g_min_y = std::min({g_min_y, s.y0, s.y1});
        g_max_y = std::max({g_max_y, s.y0, s.y1});
    }
}

// Liang-Barsky: clip a segment to |x|,|y| <= h. False if nothing is left.
static bool clip_square(float &x0, float &y0, float &x1, float &y1, float h) {
    float t0 = 0.0f, t1 = 1.0f;
    const float dx = x1 - x0, dy = y1 - y0;
    const float p[4] = {-dx, dx, -dy, dy};
    const float q[4] = {x0 + h, h - x0, y0 + h, h - y0};
    for (int k = 0; k < 4; k++) {
        if (p[k] == 0.0f) {
            if (q[k] < 0.0f)
                return false;
            continue;
        }
        const float r = q[k] / p[k];
        if (p[k] < 0.0f) {
            if (r > t1)
                return false;
            t0 = std::max(t0, r);
        } else {
            if (r < t0)
                return false;
            t1 = std::min(t1, r);
        }
    }
    const float ax = x0 + t0 * dx, ay = y0 + t0 * dy;
    x1 = x0 + t1 * dx;
    y1 = y0 + t1 * dy;
    x0 = ax;
    y0 = ay;
    return true;
}

bool minimap_full_course_active(const swrObjJdge *jdge) {
    return updated_minimaps_on() && jdge->hud_mode == swrObjJdge_HUDMODE_MINIMAP_NEAR;
}

// Remove this frame's road dots (type 0) from the game's queue; the start, rival and player markers
// stay the game's own glyphs.
static void drop_road_dots(int dot_start) {
    if (dot_start < 0 || dot_start > numMiniMapPositions)
        return;
    int w = dot_start;
    for (int r = dot_start; r < numMiniMapPositions && r < 190; r++) {
        if (miniMapDotTypes[r] == 0)
            continue;
        miniMapDotTypes[w] = miniMapDotTypes[r];
        miniMapPositions[w][0] = miniMapPositions[r][0];
        miniMapPositions[w][1] = miniMapPositions[r][1];
        w++;
    }
    numMiniMapPositions = w;
}

// Height (design units) of the radar's marker glyph cell in font 0.
static float radar_glyph_height() {
    const uint8_t *font = *(const uint8_t *const *) 0x00e99720;
    if (font == nullptr)
        return 9.0f;
    const uint8_t first = font[0x5a], last = font[0x5b];
    const uint8_t *table = *(const uint8_t *const *) (font + 0x5c);
    const uint8_t c = 'X';
    if (table == nullptr || c < first || c > last)
        return 9.0f;
    const short h = *(const short *) (table + (c - first) * 16 + 0x0e);
    return h > 0 && h < 40 ? (float) h : 9.0f;
}

static void build_radar(const swrObjJdge *jdge) {
    const rdMatrix44 &m = swrViewport_array[1].model_matrix;
    const float vx = m.vD.x, vy = m.vD.y;
    float dx = m.vB.x, dy = m.vB.y;
    const float l = sqrtf(dx * dx + dy * dy);
    if (l < 1e-6f)
        return;
    dx /= l;
    dy /= l;
    const float rot_a = -dx, rot_b = dy;
    const float sx_scale = ((GameSettingFlags & 0x4000) ? -RADAR_HALF : RADAR_HALF) / RADAR_RANGE;
    const float sy_scale = RADAR_HALF / RADAR_RANGE;
    const float cx = -swrObjJdge_minimapAnchorX;
    auto to_radar = [&](float wx, float wy, float &ox, float &oy) {
        const float px = (wx - vx) * sx_scale, py = (wy - vy) * sy_scale;
        ox = py * rot_a + px * rot_b;
        oy = px * dx + py * dy;
    };
    // The game places its markers on whole design units (truncating), so shift the lines by the same
    // amount the player's X was moved: the X then sits exactly on the road it is driving.
    float ox = 0.0f, oy = 0.0f;
    if (firstLocalPlayer != nullptr && firstLocalPlayer->obj_test_ptr != nullptr) {
        float x, y;
        to_radar(firstLocalPlayer->obj_test_ptr->transform.vD.x,
                 firstLocalPlayer->obj_test_ptr->transform.vD.y, x, y);
        const float fx = cx + x, fy = RADAR_CY - y;
        ox = (float) (int) fx - fx;
        oy = (float) (int) fy - fy;
    }
    // The game draws each marker glyph's cell from (x - w/2, y + h/2): centred one glyph height below
    // its point. Move the road the same way so the markers sit on it.
    oy += radar_glyph_height();
    for (const Seg &s: g_world) {
        // Same transform as the game's dots (swrObjJdge_DrawRaceHUD).
        const float px0 = (s.x0 - vx) * sx_scale, py0 = (s.y0 - vy) * sy_scale;
        const float px1 = (s.x1 - vx) * sx_scale, py1 = (s.y1 - vy) * sy_scale;
        float ax = py0 * rot_a + px0 * rot_b, ay = px0 * dx + py0 * dy;
        float bx = py1 * rot_a + px1 * rot_b, by = px1 * dx + py1 * dy;
        if (!clip_square(ax, ay, bx, by, 45.0f))// past the backing box; the draw crops to it
            continue;
        g_frame_segs.push_back(
            {cx + ax + ox, RADAR_CY - ay + oy, cx + bx + ox, RADAR_CY - by + oy});
    }
}

// The race positions' size. swrText_RenderString draws "~F" text at the half scale it reads from
// 0x004ac64c; a slot set here is drawn at its own scale instead, every time it is drawn (the
// fixed-timestep render can draw a tick's entries more than once) while it holds the same text.
struct KeptScale {
    float scale = 0.0f;
    char text[16] = {};
};
static KeptScale g_kept_scale[128];
static float *const kHalfScale = (float *) 0x004ac64c;
static constexpr uintptr_t kRenderString = 0x0042ec50;// swrText_RenderString(char*)

static void set_half_scale(float f) {
    if (*kHalfScale == f)
        return;
    DWORD old;
    if (VirtualProtect(kHalfScale, sizeof(float), PAGE_READWRITE, &old)) {
        *kHalfScale = f;
        VirtualProtect(kHalfScale, sizeof(float), old, &old);
    }
}

static void text_entry1_scale(int slot, float scale) {
    if (slot < 0 || slot >= 128 ||
        strlen(swrTextEntries1Text[slot]) >= sizeof(g_kept_scale[0].text))
        return;
    g_kept_scale[slot].scale = scale;
    strcpy(g_kept_scale[slot].text, swrTextEntries1Text[slot]);
}

static void text_entry1_scale_clear() {
    for (KeptScale &k: g_kept_scale)
        k.scale = 0.0f;
}

static void swrText_RenderString_delta(char *text) {
    using RenderString = void (*)(char *);
    const ptrdiff_t off = text - &swrTextEntries1Text[0][0];
    if (off >= 0 && off < 128 * 128 && off % 128 == 0) {
        const KeptScale &k = g_kept_scale[off / 128];
        if (k.scale > 0.0f && strcmp(text, k.text) == 0) {
            set_half_scale(k.scale);
            hook_call_original((RenderString) kRenderString, text);
            set_half_scale(0.5f);
            return;
        }
    }
    hook_call_original((RenderString) kRenderString, text);
}

void minimap_install_hooks(void) {
    hook_function("swrText_RenderString", (uint32_t) kRenderString,
                  (uint8_t *) swrText_RenderString_delta);
}

// Horizontal advance (design units) of a digit in font 4, the race-position font.
static float digit_advance(char c) {
    const uint8_t *font = *(const uint8_t *const *) (0x00e99720 + 4 * 4);
    if (font == nullptr)
        return 8.0f;
    const uint8_t first = font[0x5a], last = font[0x5b];
    const uint8_t *table = *(const uint8_t *const *) (font + 0x5c);
    if (table == nullptr || (uint8_t) c < first || (uint8_t) c > last)
        return 8.0f;
    const short a = *(const short *) (table + ((uint8_t) c - first) * 16 + 0x02);
    return a > 0 && a < 64 ? (float) a : 8.0f;
}

// A race position at (x, y): FULLMAP_NUMBER_SCALE of the HUD text size ("~F" text, drawn at a size
// set per entry: text_entry1_scale), each digit its own entry, closer together than the font spaces
// them. That size scales the position too, so it is stored divided by it.
static void place_number(float x, float y, int position, bool me) {
    const float k = FULLMAP_NUMBER_SCALE;
    char digits[16];
    snprintf(digits, sizeof(digits), "%d", position);
    for (const char *d = digits; *d; d++) {
        char buf[16];
        snprintf(buf, sizeof(buf), "~F4~s%c", *d);
        const int before = swrTextEntries1Count;
        ((text_entry1_t) swrText_CreateTextEntry1_ADDR)((int) lroundf(x), (int) lroundf(y), -1, -1,
                                                        me ? 0 : -1, -1, buf);
        if (swrTextEntries1Count == before + 1 && before < 128) {
            short *pos = swrTextEntries1Pos[before];
            pos[0] = (short) lroundf((float) pos[0] / k);
            pos[1] = (short) lroundf((float) pos[1] / k);
            text_entry1_scale(before, k);
        }
        x += digit_advance(*d) * k * FULLMAP_DIGIT_STEP;
    }
}

static void build_full_course(const swrObjJdge *jdge) {
    const bool mirror = (GameSettingFlags & 0x4000) != 0;
    const float w = std::max(g_max_x - g_min_x, 1.0f), h = std::max(g_max_y - g_min_y, 1.0f);
    const float bw = FULLMAP_X1 - FULLMAP_X0, bh = FULLMAP_Y1 - FULLMAP_Y0;
    const float k = std::min(bw / w, bh / h);
    const float mx = (g_min_x + g_max_x) * 0.5f, my = (g_min_y + g_max_y) * 0.5f;
    const float cx = (FULLMAP_X0 + FULLMAP_X1) * 0.5f, cy = (FULLMAP_Y0 + FULLMAP_Y1) * 0.5f;
    auto map = [&](float x, float y, float &ox, float &oy) {
        ox = cx + (mirror ? -(x - mx) : (x - mx)) * k;
        oy = cy - (y - my) * k;// north up
    };
    for (const Seg &s: g_world) {
        Seg d;
        map(s.x0, s.y0, d.x0, d.y0);
        map(s.x1, s.y1, d.x1, d.y1);
        g_frame_segs.push_back(d);
    }
    // Start line: the game's own start marks (cyan dots, as on the radar), across the track along
    // the start matrix's x axis, 6 design units long. Queued like the radar's, so they are drawn by
    // the game's marker pass: right-anchored here by hand (that pass draws at plain design x * scale),
    // and raised one glyph height (the pass draws a marker's glyph one height below its point).
    {
        float sx0, sy0, sx1, sy1;
        const rdMatrix44 &st = jdge->unk80_mat;
        map(st.vD.x - st.vA.x, st.vD.y - st.vA.y, sx0, sy0);
        map(st.vD.x + st.vA.x, st.vD.y + st.vA.y, sx1, sy1);
        float ex = sx1 - sx0, ey = sy1 - sy0;
        const float l = sqrtf(ex * ex + ey * ey);
        float cx0, cy0;
        map(st.vD.x, st.vD.y, cx0, cy0);
        if (l > 1e-6f) {
            ex = ex / l * 3.0f;
            ey = ey / l * 3.0f;
            const float shift = ui_enabled() && ui_sprite_scale() > 0.0f
                                    ? 2.0f * ui_center_offset_px() / ui_sprite_scale()
                                    : 0.0f;
            const float lift = radar_glyph_height();
            short last_x = -32768, last_y = -32768;
            for (int k = 0; k <= 6; k++) {
                const float t = (float) k / 6.0f * 2.0f - 1.0f;
                const short x = (short) lroundf(cx0 + ex * t + shift),
                            y = (short) lroundf(cy0 + ey * t - lift);
                if (x == last_x && y == last_y)
                    continue;
                ((add_minimap_dot_t) AddDotToMiniMap_ADDR)(MINIMAP_DOT_START, x, y);
                last_x = x, last_y = y;
            }
        }
    }

    // Each racer's HUD flag sprite (0x2b + score index), scaled down, centred on their pod. Rivals
    // first, the player last; sprite ids draw in order, so a later id is on top.
    const sprite_setpos_t set_pos = (sprite_setpos_t) swrSprite_SetPos_ADDR;
    const sprite_setdim_t set_dim = (sprite_setdim_t) swrSprite_SetDim_ADDR;
    const sprite_setvisible_t set_visible = (sprite_setvisible_t) swrSprite_SetVisible_ADDR;
    const sprite_setcolor_t set_color = (sprite_setcolor_t) swrSprite_SetColor_ADDR;
    ui_hud_marker_mode = swrObjJdge_HUDMODE_MINIMAP_NEAR;// right-edge anchoring (ui_hud_marker_x)
    for (int i = 0; i < jdge->num_players && i < 20; i++) {
        swrScore *s = &swrScoresPtr[i];
        if ((s->flag & 1) == 0 || (s->flag & 2) != 0 || s->obj_test_ptr == nullptr ||
            *s->pilotId == -1)
            continue;
        const short id = (short) (0x2b + i);
        const bool me = s == firstLocalPlayer;
        const float dim = me ? FULLMAP_PLAYER_DIM : FULLMAP_FLAG_DIM;
        float x, y;
        map(s->obj_test_ptr->transform.vD.x, s->obj_test_ptr->transform.vD.y, x, y);
        // Centre the sprite on the point (its position is its top-left corner).
        const swrSprite &sp = swrSprite_array[id];
        if (sp.texture != nullptr && sp.texture->header.page_count > 0) {
            x -= 0.5f * dim * (float) sp.texture->header.width;
            y -= 0.5f * dim * (float) sp.texture->header.height;
        }
        float fw = 0.0f;
        if (sp.texture != nullptr && sp.texture->header.page_count > 0)
            fw = dim * (float) sp.texture->header.width;
        set_visible(id, 1);
        set_pos(id, (short) lroundf(x), (short) lroundf(y));
        set_dim(id, dim, dim);
        set_color(id, 0xff, 0xff, 0xff, me ? 0xff : 0xe0);
        // Race position just right of the flag (yellow for the player, white for rivals, as the
        // gap-arrow markers number them).
        if ((short) s->results_P1_Position > 0)
            place_number(x + fw + 1.0f, y, (int) (short) s->results_P1_Position, me);
    }
    ui_hud_marker_mode = -1;
}

void minimap_after_draw_race_hud(swrObjJdge *jdge, int dot_start, bool full_course) {
    g_frame_segs.clear();
    g_frame_valid = false;
    g_frame_built_ms = GetTickCount64();
    if (!updated_minimaps_on() || jdge == nullptr || jdge->unk2c_spline == nullptr)
        return;
    const swrSpline *spline = jdge->unk2c_spline;
    if (spline != g_seg_spline || spline->num_control_points != g_seg_points)
        build_world_segments(spline);
    if (g_world.empty())
        return;
    if (full_course) {
        text_entry1_scale_clear();
        build_full_course(jdge);
        g_frame_right_anchored = true;
        g_frame_alpha = 1.0f;
        g_frame_backing = true;
        g_frame_valid = true;
    } else if (jdge->hud_mode == swrObjJdge_HUDMODE_MINIMAP_FAR) {
        drop_road_dots(dot_start);
        build_radar(jdge);
        g_frame_right_anchored = false;
        g_frame_alpha = miniMapAlpha;
        g_frame_backing = false;
        g_frame_valid = g_frame_alpha > 0.0f;
    }
}

// ---- drawing -----------------------------------------------------------------------------------

// Sprite design units -> framebuffer pixels (y down), as the HUD sprites are placed.
static void design_to_px(float x, float y, bool right_anchored, float &px, float &py) {
    const float W = (float) swrDisplay_screenWidth, H = (float) swrDisplay_screenHeight;
    if (ui_enabled()) {
        const float s = ui_sprite_scale();
        // Right-anchored: the same shift ui_hud_marker_x gives the flags (two centring offsets).
        // The radar's own anchor constant is already shifted (ui_apply_radar_anchor).
        px = x * s + (right_anchored ? 2.0f * ui_center_offset_px() : 0.0f);
        py = y * s;
    } else {
        px = x * W / 320.0f;
        py = y * H / 240.0f;
    }
}

static GLuint g_prog = 0, g_vao = 0, g_vbo = 0;
static GLuint g_tex_prog = 0;
static GLint g_tex_u_color = -1, g_tex_u_tex = -1;
static bool g_prog_failed = false;

static GLuint link_program(const char *vs, const char *fs) {
    auto compile = [](GLenum type, const char *src) -> GLuint {
        const GLuint sh = glCreateShader(type);
        glShaderSource(sh, 1, &src, nullptr);
        glCompileShader(sh);
        GLint ok = 0;
        glGetShaderiv(sh, GL_COMPILE_STATUS, &ok);
        if (!ok) {
            glDeleteShader(sh);
            return 0;
        }
        return sh;
    };
    const GLuint v = compile(GL_VERTEX_SHADER, vs), f = compile(GL_FRAGMENT_SHADER, fs);
    GLuint prog = 0;
    if (v && f) {
        prog = glCreateProgram();
        glAttachShader(prog, v);
        glAttachShader(prog, f);
        glLinkProgram(prog);
        GLint ok = 0;
        glGetProgramiv(prog, GL_LINK_STATUS, &ok);
        if (!ok) {
            glDeleteProgram(prog);
            prog = 0;
        }
    }
    if (v)
        glDeleteShader(v);
    if (f)
        glDeleteShader(f);
    return prog;
}

static bool ensure_program() {
    if (g_prog != 0)
        return true;
    if (g_prog_failed)
        return false;
    // Coloured triangles (pos, rgba).
    g_prog = link_program("#version 330 core\n"
                          "layout(location=0) in vec2 p;\n"
                          "layout(location=1) in vec4 c;\n"
                          "out vec4 col;\n"
                          "void main(){ col = c; gl_Position = vec4(p, 0.0, 1.0); }\n",
                          "#version 330 core\n"
                          "in vec4 col;\n"
                          "out vec4 o;\n"
                          "void main(){ o = col; }\n");
    // The road: one colour, its coverage read from the road target (screen-sized, same pixels).
    g_tex_prog =
        link_program("#version 330 core\n"
                     "layout(location=0) in vec2 p;\n"
                     "out vec2 uv;\n"
                     "void main(){ uv = p * 0.5 + 0.5; gl_Position = vec4(p, 0.0, 1.0); }\n",
                     "#version 330 core\n"
                     "in vec2 uv;\n"
                     "uniform sampler2D t;\n"
                     "uniform vec4 c;\n"
                     "out vec4 o;\n"
                     "void main(){ o = vec4(c.rgb, c.a * texture(t, uv).a); }\n");
    if (g_prog == 0 || g_tex_prog == 0) {
        g_prog_failed = true;
        return false;
    }
    g_tex_u_color = glGetUniformLocation(g_tex_prog, "c");
    g_tex_u_tex = glGetUniformLocation(g_tex_prog, "t");
    glGenVertexArrays(1, &g_vao);
    glGenBuffers(1, &g_vbo);
    glBindVertexArray(g_vao);
    glBindBuffer(GL_ARRAY_BUFFER, g_vbo);
    glVertexAttribPointer(0, 2, GL_FLOAT, GL_FALSE, 6 * sizeof(float), (void *) 0);
    glEnableVertexAttribArray(0);
    glVertexAttribPointer(1, 4, GL_FLOAT, GL_FALSE, 6 * sizeof(float),
                          (void *) (2 * sizeof(float)));
    glEnableVertexAttribArray(1);
    glBindVertexArray(0);
    return true;
}

// The road is drawn as coverage into its own target with max blending, then laid over the HUD in one
// colour: so a see-through road stays evenly see-through where its pieces overlap (joins, crossings).
// A screen-sized coverage target: the radar's (redrawn every frame, as it turns) and the full
// map's (drawn once and kept: the course doesn't change during a race).
struct CoverageTarget {
    GLuint fbo = 0, tex = 0;
    int w = 0, h = 0;
};
static CoverageTarget g_radar_cov, g_full_cov;
// What the full map's kept coverage was drawn from; redrawn when any of it changes.
struct FullMapKey {
    size_t segs = 0;
    double sum = 0.0;
    float s = 0.0f, W = 0.0f, H = 0.0f, offset = 0.0f;
    int vw = 0, vh = 0;
    bool operator==(const FullMapKey &o) const {
        return segs == o.segs && sum == o.sum && s == o.s && W == o.W && H == o.H &&
               offset == o.offset && vw == o.vw && vh == o.vh;
    }
};
static FullMapKey g_full_key;
static bool g_full_drawn = false;

static bool ensure_coverage_target(CoverageTarget &t, int w, int h) {
    if (t.fbo != 0 && t.w == w && t.h == h)
        return true;
    if (&t == &g_full_cov)
        g_full_drawn = false;
    if (t.tex == 0)
        glGenTextures(1, &t.tex);
    if (t.fbo == 0)
        glGenFramebuffers(1, &t.fbo);
    GLint prev_tex = 0;
    glGetIntegerv(GL_TEXTURE_BINDING_2D, &prev_tex);
    glBindTexture(GL_TEXTURE_2D, t.tex);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, w, h, 0, GL_RGBA, GL_UNSIGNED_BYTE, nullptr);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    glBindTexture(GL_TEXTURE_2D, (GLuint) prev_tex);
    GLint prev_fbo = 0;
    glGetIntegerv(GL_DRAW_FRAMEBUFFER_BINDING, &prev_fbo);
    glBindFramebuffer(GL_DRAW_FRAMEBUFFER, t.fbo);
    glFramebufferTexture2D(GL_DRAW_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, t.tex, 0);
    const bool ok = glCheckFramebufferStatus(GL_DRAW_FRAMEBUFFER) == GL_FRAMEBUFFER_COMPLETE;
    glBindFramebuffer(GL_DRAW_FRAMEBUFFER, (GLuint) prev_fbo);
    if (!ok)
        return false;
    t.w = w;
    t.h = h;
    return true;
}

static std::vector<float> g_verts;

static void push_vertex(float px, float py, const float c[4]) {
    const float W = (float) swrDisplay_screenWidth, H = (float) swrDisplay_screenHeight;
    g_verts.push_back(px / W * 2.0f - 1.0f);
    g_verts.push_back(1.0f - py / H * 2.0f);
    g_verts.insert(g_verts.end(), c, c + 4);
}

static void push_quad(float ax, float ay, float bx, float by, float cx, float cy, float dx,
                      float dy, const float ca[4], const float cb[4], const float cc[4],
                      const float cd[4]) {
    push_vertex(ax, ay, ca);
    push_vertex(bx, by, cb);
    push_vertex(cx, cy, cc);
    push_vertex(ax, ay, ca);
    push_vertex(cx, cy, cc);
    push_vertex(dx, dy, cd);
}

// Road coverage (white, alpha = coverage): a solid band of half-width h with a 1 px soft rim.
static const float COV_IN[4] = {1.0f, 1.0f, 1.0f, 1.0f}, COV_OUT[4] = {1.0f, 1.0f, 1.0f, 0.0f};

static void push_road_band(float x0, float y0, float x1, float y1, float h) {
    float dx = x1 - x0, dy = y1 - y0;
    const float l = sqrtf(dx * dx + dy * dy);
    if (l < 1e-4f)
        return;
    dx /= l;
    dy /= l;
    const float hi = std::max(h - 0.5f, 0.25f), ho = h + 0.5f;
    const float ix = -dy * hi, iy = dx * hi, ox = -dy * ho, oy = dx * ho;
    push_quad(x0 - ix, y0 - iy, x1 - ix, y1 - iy, x1 + ix, y1 + iy, x0 + ix, y0 + iy, COV_IN,
              COV_IN, COV_IN, COV_IN);
    push_quad(x0 + ix, y0 + iy, x1 + ix, y1 + iy, x1 + ox, y1 + oy, x0 + ox, y0 + oy, COV_IN,
              COV_IN, COV_OUT, COV_OUT);
    push_quad(x0 - ix, y0 - iy, x1 - ix, y1 - iy, x1 - ox, y1 - oy, x0 - ox, y0 - oy, COV_IN,
              COV_IN, COV_OUT, COV_OUT);
}

// A round join / end cap of radius h at (x, y).
static void push_road_disc(float x, float y, float h) {
    const int N = 14;
    const float hi = std::max(h - 0.5f, 0.25f), ho = h + 0.5f;
    for (int k = 0; k < N; k++) {
        const float a0 = 6.2831853f * (float) k / N, a1 = 6.2831853f * (float) (k + 1) / N;
        const float c0 = cosf(a0), s0 = sinf(a0), c1 = cosf(a1), s1 = sinf(a1);
        push_vertex(x, y, COV_IN);
        push_vertex(x + c0 * hi, y + s0 * hi, COV_IN);
        push_vertex(x + c1 * hi, y + s1 * hi, COV_IN);
        push_quad(x + c0 * hi, y + s0 * hi, x + c1 * hi, y + s1 * hi, x + c1 * ho, y + s1 * ho,
                  x + c0 * ho, y + s0 * ho, COV_IN, COV_IN, COV_OUT, COV_OUT);
    }
}

// The course as one road: bands for each piece, round joins where pieces turn or end.
static void push_road(const std::vector<Seg> &segs, float h) {
    auto same = [](float ax, float ay, float bx, float by) {
        return fabsf(ax - bx) + fabsf(ay - by) < 1e-3f;
    };
    for (size_t i = 0; i < segs.size(); i++) {
        const Seg &sg = segs[i];
        float x0, y0, x1, y1;
        design_to_px(sg.x0, sg.y0, g_frame_right_anchored, x0, y0);
        design_to_px(sg.x1, sg.y1, g_frame_right_anchored, x1, y1);
        push_road_band(x0, y0, x1, y1, h);
        const bool from_prev = i > 0 && same(segs[i - 1].x1, segs[i - 1].y1, sg.x0, sg.y0);
        if (!from_prev)
            push_road_disc(x0, y0, h);
        // Every join gets a round cap: even slight bends leave a sliver between the bands' corners
        // otherwise (seen as grain along the road).
        push_road_disc(x1, y1, h);
    }
}

// The radar's gradient backing: its texture (ej_fade1) is a white fade, tinted by the game
// (sprite 25's SetColor) to dark teal (0, 55, 71) at alpha 254.
static const float BACKING_C[3] = {0.0f, 55.0f / 255.0f, 71.0f / 255.0f};

static float road_flicker() {
    // A new brightness every ~50 ms, like the course hologram on the track screen.
    static ULONGLONG flicker_ms = 0;
    static float flicker = 1.0f;
    const ULONGLONG now = GetTickCount64();
    if (now - flicker_ms >= 50) {
        flicker_ms = now;
        flicker = 0.75f + 0.25f * (float) (rand() % 1000) / 999.0f;
    }
    return flicker;
}

static void upload_and_draw() {
    glBindBuffer(GL_ARRAY_BUFFER, g_vbo);
    glBufferData(GL_ARRAY_BUFFER, (GLsizeiptr) (g_verts.size() * sizeof(float)), g_verts.data(),
                 GL_STREAM_DRAW);
    glDrawArrays(GL_TRIANGLES, 0, (GLsizei) (g_verts.size() / 6));
}

// Layer 0: under the HUD sprites -- the full map's box and course (its flags are sprites on top).
// Layer 1: over the HUD sprites -- the radar's course (as the game's own dots sit over the radar's
// gradient backing) and the start line.
static void minimap_draw_layer(int layer) {
    if (!g_frame_valid || g_frame_segs.empty() || !updated_minimaps_on())
        return;
    // Shown until the next build; dropped once the race HUD stops being built (results, menus),
    // unless the pause menu is what stopped it.
    const bool paused = ((pause_scroll_t) GetPauseMenuScrollInOut_ADDR)() > 0.0f;
    if (!paused && GetTickCount64() - g_frame_built_ms > 300) {
        g_frame_valid = false;
        return;
    }
    const bool full_map = g_frame_backing;
    const bool draw_course = full_map ? layer == 0 : layer == 1;
    if (!draw_course)
        return;
    if (!ensure_program())
        return;
    const float s = ui_enabled() ? ui_sprite_scale() : (float) swrDisplay_screenHeight / 240.0f;
    const float a = std::clamp(g_frame_alpha, 0.0f, 1.0f);
    const float W = (float) swrDisplay_screenWidth, H = (float) swrDisplay_screenHeight;

    GLint prev_program = 0, prev_vao = 0, prev_vbo = 0, prev_fbo = 0, prev_tex = 0, prev_active = 0;
    GLint prev_src_rgb = 0, prev_dst_rgb = 0, prev_src_a = 0, prev_dst_a = 0, prev_eq_rgb = 0,
          prev_eq_a = 0;
    GLint vp[4] = {0, 0, 0, 0}, prev_scissor[4] = {0, 0, 0, 0};
    glGetIntegerv(GL_CURRENT_PROGRAM, &prev_program);
    glGetIntegerv(GL_VERTEX_ARRAY_BINDING, &prev_vao);
    glGetIntegerv(GL_ARRAY_BUFFER_BINDING, &prev_vbo);
    glGetIntegerv(GL_DRAW_FRAMEBUFFER_BINDING, &prev_fbo);
    glGetIntegerv(GL_ACTIVE_TEXTURE, &prev_active);
    glGetIntegerv(GL_BLEND_SRC_RGB, &prev_src_rgb);
    glGetIntegerv(GL_BLEND_DST_RGB, &prev_dst_rgb);
    glGetIntegerv(GL_BLEND_SRC_ALPHA, &prev_src_a);
    glGetIntegerv(GL_BLEND_DST_ALPHA, &prev_dst_a);
    glGetIntegerv(GL_BLEND_EQUATION_RGB, &prev_eq_rgb);
    glGetIntegerv(GL_BLEND_EQUATION_ALPHA, &prev_eq_a);
    glGetIntegerv(GL_VIEWPORT, vp);
    glGetIntegerv(GL_SCISSOR_BOX, prev_scissor);
    const GLboolean depth_on = glIsEnabled(GL_DEPTH_TEST), blend_on = glIsEnabled(GL_BLEND),
                    cull_on = glIsEnabled(GL_CULL_FACE), scissor_on = glIsEnabled(GL_SCISSOR_TEST);
    glDisable(GL_DEPTH_TEST);
    glDisable(GL_CULL_FACE);
    glDisable(GL_SCISSOR_TEST);
    glEnable(GL_BLEND);
    glBlendEquation(GL_FUNC_ADD);
    glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
    glUseProgram(g_prog);
    glBindVertexArray(g_vao);

    if (full_map && layer == 0) {
        // The radar's gradient backing colour: deepest at the top, fading out going down.
        float x0, y0, x1, y1;
        design_to_px(FULLMAP_X0 - 4.0f, FULLMAP_Y0 - 4.0f, g_frame_right_anchored, x0, y0);
        design_to_px(FULLMAP_X1 + 4.0f, FULLMAP_Y1 + 4.0f, g_frame_right_anchored, x1, y1);
        // The texture fades both brightness and alpha, so the colour darkens as it clears.
        const float ct[4] = {BACKING_C[0], BACKING_C[1], BACKING_C[2], (254.0f / 255.0f) * a};
        const float cb[4] = {0.0f, 0.0f, 0.0f, 0.0f};
        g_verts.clear();
        push_quad(x0, y0, x1, y0, x1, y1, x0, y1, ct, ct, cb, cb);
        upload_and_draw();
    }

    CoverageTarget &cov = full_map ? g_full_cov : g_radar_cov;
    if (draw_course && vp[2] > 0 && vp[3] > 0 && ensure_coverage_target(cov, vp[2], vp[3])) {
        // The area the road may cover: the full map's box, or the radar's square (cropped there).
        float rx0, ry0, rx1, ry1;
        if (full_map) {
            design_to_px(FULLMAP_X0 - 4.0f, FULLMAP_Y0 - 4.0f, true, rx0, ry0);
            design_to_px(FULLMAP_X1 + 4.0f, FULLMAP_Y1 + 4.0f, true, rx1, ry1);
        } else {
            const float cx = -swrObjJdge_minimapAnchorX;
            design_to_px(cx + RADAR_BOX_X0, RADAR_BOX_Y0, false, rx0, ry0);
            design_to_px(cx + RADAR_BOX_X1, RADAR_BOX_Y1, false, rx1, ry1);
        }
        const int sx0 = std::max(0, (int) floorf(rx0 / W * vp[2])),
                  sx1 = std::min(vp[2], (int) ceilf(rx1 / W * vp[2]));
        const int sy0 = std::max(0, (int) floorf((H - ry1) / H * vp[3])),
                  sy1 = std::min(vp[3], (int) ceilf((H - ry0) / H * vp[3]));
        // The full map's course is the same every frame: its coverage is drawn once and kept until
        // the course, the screen or the HUD scale changes. (Thousands of road pieces -- redrawing
        // them every frame cost a lot of frame rate.)
        bool redraw = true;
        if (full_map) {
            FullMapKey key;
            key.segs = g_frame_segs.size();
            for (const Seg &sg: g_frame_segs)
                key.sum += (double) sg.x0 + 3.0 * sg.y0 + 5.0 * sg.x1 + 7.0 * sg.y1;
            key.s = s, key.W = W, key.H = H, key.vw = vp[2], key.vh = vp[3];
            key.offset = ui_enabled() ? ui_center_offset_px() : 0.0f;
            redraw = !g_full_drawn || !(key == g_full_key);
            g_full_key = key;
        }
        if (sx1 > sx0 && sy1 > sy0 && redraw) {
            // Coverage pass.
            glBindFramebuffer(GL_DRAW_FRAMEBUFFER, cov.fbo);
            glViewport(0, 0, vp[2], vp[3]);
            glEnable(GL_SCISSOR_TEST);
            glScissor(sx0, sy0, sx1 - sx0, sy1 - sy0);
            glClearColor(0.0f, 0.0f, 0.0f, 0.0f);
            glClear(GL_COLOR_BUFFER_BIT);
            glBlendEquation(GL_MAX);
            glBlendFunc(GL_ONE, GL_ONE);
            g_verts.clear();
            push_road(g_frame_segs, 0.5f * ROAD_W * s);
            upload_and_draw();
            glBlendEquation(GL_FUNC_ADD);
            glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
            glBindFramebuffer(GL_DRAW_FRAMEBUFFER, (GLuint) prev_fbo);
            glViewport(vp[0], vp[1], vp[2], vp[3]);
            glDisable(GL_SCISSOR_TEST);
            if (full_map)
                g_full_drawn = true;
        }
        if (sx1 > sx0 && sy1 > sy0) {
            // Lay it over the HUD: the radar's road green, a little see-through, flickering.
            glUseProgram(g_tex_prog);
            glActiveTexture(GL_TEXTURE0);
            glGetIntegerv(GL_TEXTURE_BINDING_2D, &prev_tex);
            glBindTexture(GL_TEXTURE_2D, cov.tex);
            glUniform1i(g_tex_u_tex, 0);
            glUniform4f(g_tex_u_color, 0.0f, 1.0f, 0.0f, 0.75f * road_flicker() * a);
            const float zero[4] = {0, 0, 0, 0};
            g_verts.clear();
            push_quad(rx0, ry0, rx1, ry0, rx1, ry1, rx0, ry1, zero, zero, zero, zero);
            upload_and_draw();
            glBindTexture(GL_TEXTURE_2D, (GLuint) prev_tex);
            glUseProgram(g_prog);
            glDisable(GL_SCISSOR_TEST);
        }
    }

    glBindBuffer(GL_ARRAY_BUFFER, (GLuint) prev_vbo);
    glBindVertexArray((GLuint) prev_vao);
    glUseProgram((GLuint) prev_program);
    glActiveTexture((GLenum) prev_active);
    glBlendEquationSeparate((GLenum) prev_eq_rgb, (GLenum) prev_eq_a);
    glBlendFuncSeparate((GLenum) prev_src_rgb, (GLenum) prev_dst_rgb, (GLenum) prev_src_a,
                        (GLenum) prev_dst_a);
    glScissor(prev_scissor[0], prev_scissor[1], prev_scissor[2], prev_scissor[3]);
    if (scissor_on)
        glEnable(GL_SCISSOR_TEST);
    if (depth_on)
        glEnable(GL_DEPTH_TEST);
    if (!blend_on)
        glDisable(GL_BLEND);
    if (cull_on)
        glEnable(GL_CULL_FACE);
}

void minimap_draw_under_sprites(void) {
    minimap_draw_layer(0);
}

void minimap_draw_over_sprites(void) {
    minimap_draw_layer(1);
}

// Whether this frame shows the full map (built recently, or held through the pause menu).
static bool full_map_showing() {
    if (!g_frame_valid || !g_frame_backing || !updated_minimaps_on())
        return false;
    const bool paused = ((pause_scroll_t) GetPauseMenuScrollInOut_ADDR)() > 0.0f;
    return paused || GetTickCount64() - g_frame_built_ms <= 300;
}

// The full map's start marks are the game's marker dots, which its marker pass draws at miniMapAlpha
// -- the radar's fade, at 0 while the full map replaces the radar. Raised to 1 for that pass only:
// the game also shows the radar's gradient backing whenever it is above 0.
static bool g_alpha_held = false;
static float g_alpha_game = 0.0f;

void minimap_text_pass_begin(void) {
    if (g_alpha_held || !full_map_showing())
        return;
    g_alpha_game = miniMapAlpha;
    miniMapAlpha = 1.0f;
    g_alpha_held = true;
}

void minimap_text_pass_end(void) {
    if (!g_alpha_held)
        return;
    miniMapAlpha = g_alpha_game;
    g_alpha_held = false;
}
