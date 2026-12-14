#include <glad/glad.h>

#include "minimap_delta.h"

#include <windows.h>
#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <cstdio>
#include <vector>

extern "C" {
#include <macros.h>
#include <Swr/swrSprite.h>
#include <Swr/swrText.h>
#include <Swr/swrObj.h>
#include <globals.h>
extern FILE *hook_log;
}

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
#define ROAD_W 2.0f      // road width, design units
// The radar's gradient backing (sprite 25): x 232..294.5 (the dots' centre 264 at x = 0), y 60..122.5.
#define RADAR_BOX_X0 (-32.0f)
#define RADAR_BOX_X1 30.5f
#define RADAR_BOX_Y0 60.0f
#define RADAR_BOX_Y1 122.5f
#define FULLMAP_FLAG_DIM 0.225f// rival flag scale
#define FULLMAP_PLAYER_DIM 0.3f// the player's own flag

#define SPLINE_SAMPLES 12// line pieces per spline segment


typedef void(__cdecl *sprite_setpos_t)(short, short, short);
typedef void(__cdecl *sprite_setdim_t)(short, float, float);
typedef void(__cdecl *sprite_setvisible_t)(short, int);
typedef void(__cdecl *sprite_setcolor_t)(short, int, int, int, int);
typedef void(__cdecl *text_entry1_t)(int, int, int, int, int, int, char *);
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
static bool g_frame_has_start = false;
static Seg g_frame_start;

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
    // Start line: across the track along the start matrix's x axis (where the game puts its start
    // marks), 6 design units long.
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
            g_frame_start = {cx0 - ex, cy0 - ey, cx0 + ex, cy0 + ey};
            g_frame_has_start = true;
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
        if ((short) s->results_P1_Position > 0) {
            char buf[16];
            snprintf(buf, sizeof(buf), "~f4~s%d", (int) (short) s->results_P1_Position);
            ((text_entry1_t) swrText_CreateTextEntry1_ADDR)(
                (int) lroundf(x + fw + 1.0f), (int) lroundf(y), -1, -1, me ? 0 : -1, -1, buf);
        }
    }
    ui_hud_marker_mode = -1;
}

void minimap_after_draw_race_hud(swrObjJdge *jdge, int dot_start, bool full_course) {
    g_frame_segs.clear();
    g_frame_has_start = false;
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
static GLuint g_cov_fbo = 0, g_cov_tex = 0;
static int g_cov_w = 0, g_cov_h = 0;

static bool ensure_coverage_target(int w, int h) {
    if (g_cov_fbo != 0 && g_cov_w == w && g_cov_h == h)
        return true;
    if (g_cov_tex == 0)
        glGenTextures(1, &g_cov_tex);
    if (g_cov_fbo == 0)
        glGenFramebuffers(1, &g_cov_fbo);
    GLint prev_tex = 0;
    glGetIntegerv(GL_TEXTURE_BINDING_2D, &prev_tex);
    glBindTexture(GL_TEXTURE_2D, g_cov_tex);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, w, h, 0, GL_RGBA, GL_UNSIGNED_BYTE, nullptr);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    glBindTexture(GL_TEXTURE_2D, (GLuint) prev_tex);
    GLint prev_fbo = 0;
    glGetIntegerv(GL_DRAW_FRAMEBUFFER_BINDING, &prev_fbo);
    glBindFramebuffer(GL_DRAW_FRAMEBUFFER, g_cov_fbo);
    glFramebufferTexture2D(GL_DRAW_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, g_cov_tex, 0);
    const bool ok = glCheckFramebufferStatus(GL_DRAW_FRAMEBUFFER) == GL_FRAMEBUFFER_COMPLETE;
    glBindFramebuffer(GL_DRAW_FRAMEBUFFER, (GLuint) prev_fbo);
    if (!ok)
        return false;
    g_cov_w = w;
    g_cov_h = h;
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

// A pixel-space line of width w, solid along its centre and fading to clear at both edges (two
// quads: edge -> centre -> edge), stretched a little past each end so pieces join cleanly.
static void push_line(float x0, float y0, float x1, float y1, float w, const float c[4]) {
    float dx = x1 - x0, dy = y1 - y0;
    const float l = sqrtf(dx * dx + dy * dy);
    if (l < 1e-4f)
        return;
    dx /= l;
    dy /= l;
    const float h = w * 0.5f;
    x0 -= dx * h * 0.5f;
    y0 -= dy * h * 0.5f;
    x1 += dx * h * 0.5f;
    y1 += dy * h * 0.5f;
    const float nx = -dy * h, ny = dx * h;
    const float e[4] = {c[0], c[1], c[2], 0.0f};
    for (int side = -1; side <= 1; side += 2) {
        const float ox = nx * side, oy = ny * side;
        push_quad(x0, y0, x1, y1, x1 + ox, y1 + oy, x0 + ox, y0 + oy, c, c, e, e);
    }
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
    if (!draw_course && !(layer == 1 && g_frame_has_start))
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

    if (draw_course && vp[2] > 0 && vp[3] > 0 && ensure_coverage_target(vp[2], vp[3])) {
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
        if (sx1 > sx0 && sy1 > sy0) {
            // Coverage pass.
            glBindFramebuffer(GL_DRAW_FRAMEBUFFER, g_cov_fbo);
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
            // Lay it over the HUD: the radar's road green, a little see-through, flickering.
            glUseProgram(g_tex_prog);
            glActiveTexture(GL_TEXTURE0);
            glGetIntegerv(GL_TEXTURE_BINDING_2D, &prev_tex);
            glBindTexture(GL_TEXTURE_2D, g_cov_tex);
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

    if (layer == 1 && g_frame_has_start) {
        const float start_c[4] = {0.0f, 1.0f, 1.0f, a};// the game's start-line cyan
        float x0, y0, x1, y1;
        design_to_px(g_frame_start.x0, g_frame_start.y0, g_frame_right_anchored, x0, y0);
        design_to_px(g_frame_start.x1, g_frame_start.y1, g_frame_right_anchored, x1, y1);
        g_verts.clear();
        push_line(x0, y0, x1, y1, std::max(2.0f, 1.2f * s) * 2.0f, start_c);
        upload_and_draw();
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
