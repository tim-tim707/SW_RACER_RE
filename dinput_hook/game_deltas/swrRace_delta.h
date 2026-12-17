#pragma once

#include "types.h"

void swrRace_PoddAnimateVariousThings_delta(swrRace *player);

// Hook for the display-pod animator (FUN_004337e0): hangar inspect, selection menu, cutscenes.
// Registers the display pod's cables so they curve in the GL path outside racing.
void swrRace_AnimateDisplayPod_delta(swrModel_Node **nodes, void *transform, int a3, float a4,
                                     float a5, float a6, float a7, int animated, float a9,
                                     float a10);

// Multiplayer "no collision" toggle: skips pod-to-pod collision (all pods, on this machine) so the
// local player passes through other racers; track/wall collision is kept. Hooked by address.
void swrRace_ResolvePodCollision_delta(swrRace *player);

// ai_full_lod dust/splash fix (hooked by address, both dormant/reverse-hooked originals):
// - swrRace_SpawnGroundDustKick_delta: for non-local pods, reserve Toss-pool headroom (so AI
//   dust never starves the player's trail) and suppress the splash sound.
// - playASound_delta: drops the dust-splash sound while a non-local dust kick is being spawned.
// The game's engine damage smoke / fire moved to (and added at) the pod editor's fire spots.
void swrRace_UpdateEngineDamageFX_delta(swrRace *player);
// swrRace_Explode (0x004741d0): a blown engine breaks off as debris; the first one can be
// survivable (pod_wreck).
void __cdecl swrRace_Explode_delta(swrRace *player, int side);
// swrObjTest_F3 (0x00470610): re-place knocked-off engines after it pushes the part matrices.
void __cdecl swrObjTest_F3_delta(swrRace *player);
// swrRace_HandleDeathExplosion (0x00474970): the whole pod blows up -- its pieces fly apart.
void __cdecl swrRace_HandleDeathExplosion_delta(swrRace *player, int arg);

void swrRace_SpawnGroundDustKick_delta(swrRace *player, float *transform, float sx, float sy,
                                       float sz, float param_6, int param_7);
void playASound_delta(int sound_id, short priority, float volume, float pitch, int flags);

// Rebuilds the dust-kick Toss pool with more slots (stock is 16) so full-LOD AI dust no longer
// starves the player's trail. Replaces swrObjToss_AddDustKickModelsToScene (hooked by address).
void swrObjToss_AddDustKickModelsToScene_delta();

// Time-correct traction: re-scales swrRace_ApplyTraction's per-step slide blend so sliding decays
// at the same rate per second at any sim rate (identical to vanilla at the reference rate).
// Hooks swrRace_ApplyTraction by address.
extern bool swrRace_tractionDtCorrect;
extern float swrRace_tractionReferenceHz;
void swrRace_ApplyTraction_delta(swrRace *player, float b, rdVector3 *c, rdVector3 *d);

// True for the delta-owned dust-kick wrapper nodes (lets the renderer hide the stock dust when
// Pod FX particle dust replaces it).
bool swrRace_IsDustKickNode(const swrModel_Node *node);

// Widens far-AI ground contact (clamps lodDistance for visible non-local pods) so distant AI run their
// full ground/shadow pipeline and kick up dust. Hooks swrObjTest_F0 by address.
void swrObjTest_F0_delta(swrRace *player);

// "Boost at any speed" / "No boost charge timer" cheats: force boost eligibility and skip the charge
// hold for the local pod, set before the original runs (it snapshots flags0). Hooks
// swrRace_UpdatePlayerControl by address (not reimplemented in src).
void swrRace_UpdatePlayerControl_delta(swrRace *player);

// "Tilt at any speed" cheat: bypasses swrRace_Tilt's stock low-speed bank gate for the local pod.
// Hooks swrRace_Tilt by address (reverse-hooked in src).
void swrRace_Tilt_delta(swrRace *player, float b);

// Cable-curve amplitude for a curently-curved cable node (-1.0 = not a curved cable). Consumed by
// the renderer to bend the cable mesh in the GL path.
float swrRace_GetCableBendAmplitude(const swrModel_Node *node);

// The racer and engine (part index 1..4) a racing pod's cable node runs to; false for other nodes
// (and for display pods). For the renderer's cable clearance.
bool swrRace_GetCableOwner(const swrModel_Node *node, const swrRace **racer, int *engine_part,
                           int *index = nullptr);

// A cable of the character-select display pod: its pilot, index (0..3 = slots 10..13) and the
// local transforms of the cable, cockpit and engine nodes it joins (siblings under one parent).
bool swrRace_GetDisplayCable(const swrModel_Node *node, int *pilot, int *index, rdMatrix44 *cable,
                             rdMatrix44 *cockpit, rdMatrix44 *engine);

// Drop all recorded cable nodes (call on track load so freed node pointers aren't reused).
void swrRace_ClearCableBends();

// Drop recorded cable nodes at or above `begin` in the asset buffer. A model load rewinds the
// buffer, so the next model (e.g. the next pod in vehicle select) reuses those node addresses.
void swrRace_DropCableBendsFrom(const char *begin);

// Post-race results handler. When the Pod Unlock Scene skip is on, stops the results flow from
// transitioning to that scene while still doing the favorite-pilot unlock it would have done.
void swrRace_ResultsMenu_delta(swrObjHang *hang);

// Profile load: also folds the loaded profile's track unlocks into the free-play unlocks
// (g_aBeatTracksGlobal), which stock only does on the post-race results screen.
void swrRace_CopyProfileFromSave_delta(int workingSlot, int savedSlot);
