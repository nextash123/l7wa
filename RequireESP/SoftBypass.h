#pragma once
#ifdef __cplusplus
extern "C" {
#endif
float SoftClampRecoil(float scale);   // 0.35–0.80 + jitter
float SoftClampSpeed(float v);        // ≤ 1.15
float SoftClampAimFov(float fov);     // ≤ 75
float SoftClampAimSmooth(float s);    // ≥ 4.0
#ifdef __cplusplus
}
#endif
