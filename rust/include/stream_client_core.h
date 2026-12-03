#ifndef STREAM_CLIENT_CORE_H
#define STREAM_CLIENT_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Protocol constants aligned with stream-host & stream-wire */
#define SC_CAP_REALTIME_INPUT       (1ULL << 1)
#define SC_CAP_AUDIO                (1ULL << 6)
#define SC_CAP_MICROPHONE           (1ULL << 7)
#define SC_CAP_KEYBOARD             (1ULL << 8)
#define SC_CAP_SCROLL               (1ULL << 9)
#define SC_CAP_POINTER              (1ULL << 10)
#define SC_CAP_VIDEO_RS_FEC         (1ULL << 11)
#define SC_CAP_FRAME_SCOPED_SHARDS  (1ULL << 12)

#define SC_EXT_CURSOR               (1ULL << 13)
#define SC_EXT_VIRTUAL_DISPLAY      (1ULL << 14)

#define SC_DISPLAY_FLAG_PRIMARY     (1U << 0)
#define SC_DISPLAY_FLAG_HDR         (1U << 1)
#define SC_DISPLAY_FLAG_ACTIVE      (1U << 2)
#define SC_DISPLAY_FLAG_VIRTUAL     (1U << 3)

#define SC_ACL_START_STREAM         (1ULL << 0)
#define SC_ACL_SEND_INPUT           (1ULL << 3)
#define SC_ACL_VIEW_DISPLAYS        (1ULL << 4)

#define SC_CODEC_H264               1U
#define SC_CODEC_HEVC               2U

#define SC_RANGE_SDR                0U
#define SC_RANGE_HDR10              1U

#define SC_STATE_DISCONNECTED       0U
#define SC_STATE_CONNECTING         1U
#define SC_STATE_ADMITTED           2U
#define SC_STATE_STREAMING          3U
#define SC_STATE_SWITCHING          4U
#define SC_STATE_ERROR              5U

typedef struct ScClient ScClient;

typedef struct {
    uint8_t host_id[16];
    char host_uuid[37];
    char host_hint[256];
    bool has_host_hint;
    uint16_t port;
    uint8_t token[16];
    uint8_t secret[32];
    uint8_t host_pin[32];
} ScPairingInfo;

typedef struct {
    uint8_t principal_id[16];
    uint8_t host_id[16];
    uint64_t permissions;
    uint64_t credential_epoch;
    uint64_t auth_generation;
    uint8_t instance_visibility;
} ScPairingResult;

typedef struct {
    const char *host;
    uint16_t port;
} ScRoute;

typedef struct {
    uint8_t host_id[16];
    char name[256];
    char version[64];
    uint16_t port;
    uint64_t negotiated_caps;
    uint32_t max_sessions;
    uint32_t available_sessions;
    uint64_t permissions;
    uint64_t auth_generation;
    uint8_t visibility;
} ScHostInfo;

typedef struct {
    uint8_t display_id[16];
    char name[257];
    uint32_t width;
    uint32_t height;
    uint32_t refresh_num;
    uint32_t refresh_den;
    int32_t origin_x;
    int32_t origin_y;
    uint32_t flags;
} ScDisplayInfo;

typedef struct {
    uint16_t width;
    uint16_t height;
    uint32_t fps_num;
    uint32_t fps_den;
    uint32_t bitrate_kbps;
    bool prefer_hevc;
    bool hdr10;
} ScVideoConfig;

typedef struct {
    uint16_t codec;
    uint16_t profile_idc;
    uint8_t bit_depth;
    uint8_t chroma;
    uint8_t dynamic_range;
    uint16_t width;
    uint16_t height;
    uint32_t fps_num;
    uint32_t fps_den;
    uint32_t bitrate_kbps;
    uint8_t initial_fec_pct;
    uint8_t min_fec_pct;
    uint8_t max_fec_pct;
    uint32_t generation;
    uint32_t wire_id;
} ScVideoProfile;

typedef struct {
    uint32_t frame_id;
    bool is_key;
    uint16_t codec;
    uint8_t dynamic_range;
    uint16_t width;
    uint16_t height;
    const uint8_t *data;
    size_t len;
} ScVideoFrame;

typedef struct {
    uint64_t sample_index;
    const int16_t *pcm;
    size_t frame_count;      /* stereo frames (960 frames = 1920 int16 samples) */
    size_t recovered_shards;
    size_t concealed_packets;
    bool decoder_reset;
} ScAudioBlock;

typedef struct {
    uint32_t wire_id;
    uint32_t source_width;
    uint32_t source_height;
    int32_t x;
    int32_t y;
    bool has_shape;
    uint16_t width;
    uint16_t height;
    int32_t hot_x;
    int32_t hot_y;
    uint16_t bitmap_width;
    uint16_t bitmap_height;
    const uint8_t *bgra;
    size_t bgra_len;
} ScCursorUpdate;

typedef struct {
    double rtt_ms;
    uint16_t dgram_max_size;
    uint64_t video_frames_received;
    uint64_t video_fec_recovered;
    uint64_t video_idr_requests;
    uint64_t audio_blocks_emitted;
    uint64_t audio_fec_recovered;
    uint64_t audio_concealed;
    uint64_t mic_packets_sent;
    bool is_resumed_0rtt;
    int32_t active_route_index;
    uint64_t negotiated_caps;
    uint64_t selected_extensions;
    uint64_t permissions;
} ScStats;

/* Signs raw transcript bytes with client's ECDSA P-256 key, writing canonical low-S DER signature. */
typedef bool (*ScSignCallback)(
    void *ctx,
    const uint8_t *transcript,
    size_t transcript_len,
    uint8_t *sig_out,
    size_t sig_cap,
    size_t *sig_len_out
);

typedef struct {
    void (*on_state)(void *ctx, uint32_t state, uint64_t code, const char *detail);
    void (*on_video_profile)(void *ctx, const ScVideoProfile *profile);
    void (*on_video_frame)(void *ctx, const ScVideoFrame *frame);
    void (*on_audio_pcm)(void *ctx, const ScAudioBlock *block);
    void (*on_cursor)(void *ctx, const ScCursorUpdate *update);
    void (*on_route_ready)(void *ctx, int32_t route_index, const char *host, uint16_t port);
} ScEventCallbacks;

/* Parse and validate a sunshine://pair/v1/... invitation URI without network I/O. */
bool sc_parse_pairing_uri(
    const char *uri,
    ScPairingInfo *out_info,
    char *err_buf,
    size_t err_cap
);

/* Complete one-shot sunshine-pair/1 pairing handshake. */
bool sc_pair(
    const char *uri,
    const char *host_override,
    uint16_t port_override,
    const char *client_name,
    const uint8_t *client_spki,
    size_t client_spki_len,
    void *sign_ctx,
    ScSignCallback sign_cb,
    ScPairingResult *out_result,
    char *err_buf,
    size_t err_cap
);

/* Verify an existing paired host's new/edited route via pinned sunshine-pair/1 TLS handshake. */
bool sc_verify_route(
    const char *host,
    uint16_t port,
    const uint8_t host_pin[32],
    char *err_buf,
    size_t err_cap
);

/* Utility: compute SHA-256(bytes) for SPKI fingerprinting & deterministic Keychain aliases. */
void sc_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

/* Utility: normalize an ECDSA P-256 DER signature to canonical low-S minimal DER. */
bool sc_normalize_p256_der_signature(
    const uint8_t *sig_in,
    size_t sig_in_len,
    uint8_t *sig_out,
    size_t sig_out_cap,
    size_t *sig_out_len
);

/* Client lifecycle */
ScClient *sc_client_new(ScEventCallbacks callbacks, void *ctx);
void sc_client_free(ScClient *client);

/* Connect with Happy-Eyeballs route racing (up to 8 routes) and optional 0-RTT resumption. */
bool sc_client_connect(
    ScClient *client,
    const ScRoute *routes,
    size_t route_count,
    const uint8_t host_id[16],
    const uint8_t host_pin[32],
    const uint8_t principal_id[16],
    uint64_t credential_epoch,
    uint64_t observed_auth_generation,
    const uint8_t *client_spki,
    size_t client_spki_len,
    bool enable_0rtt,
    bool enable_audio,
    bool enable_mic,
    bool enable_input,
    const char *software_version,
    void *sign_ctx,
    ScSignCallback sign_cb,
    char *err_buf,
    size_t err_cap
);

bool sc_client_fetch_host_info(
    ScClient *client,
    ScHostInfo *out_info,
    char *err_buf,
    size_t err_cap
);

bool sc_client_fetch_displays(
    ScClient *client,
    uint64_t *out_catalog_revision,
    uint64_t *out_selected_extensions,
    ScDisplayInfo *out_displays,
    size_t max_displays,
    size_t *out_count,
    char *err_buf,
    size_t err_cap
);

bool sc_client_start_stream(
    ScClient *client,
    const uint8_t display_id[16],
    uint64_t catalog_revision,
    const ScVideoConfig *config,
    ScVideoProfile *out_profile,
    char *err_buf,
    size_t err_cap
);

bool sc_client_switch_display(
    ScClient *client,
    const uint8_t display_id[16],
    uint64_t catalog_revision,
    const ScVideoConfig *config,
    ScVideoProfile *out_profile,
    char *err_buf,
    size_t err_cap
);

bool sc_client_stop_stream(
    ScClient *client,
    char *err_buf,
    size_t err_cap
);

bool sc_client_request_idr(ScClient *client);

/* Input methods (thread-safe, non-blocking enqueue) */
bool sc_client_send_key(
    ScClient *client,
    uint16_t usage_page,
    uint16_t usage,
    bool pressed,
    uint8_t modifiers
);

bool sc_client_send_pointer_move(ScClient *client, uint16_t x, uint16_t y);

bool sc_client_send_pointer_button(
    ScClient *client,
    uint16_t x,
    uint16_t y,
    uint8_t button,
    bool pressed
);

bool sc_client_send_scroll(
    ScClient *client,
    bool has_pos,
    uint16_t x,
    uint16_t y,
    int16_t vertical,
    int16_t horizontal
);

/* Microphone uplink: 960 mono int16 samples (20 ms @ 48 kHz) -> Opus VOIP -> channel 8 datagram */
bool sc_client_send_mic_pcm(ScClient *client, const int16_t *pcm, size_t sample_count);
bool sc_client_set_mic_bitrate(ScClient *client, int32_t bitrate_bps);

/* Trigger QUIC socket rebind / path migration on macOS network change */
bool sc_client_follow_route(ScClient *client);

bool sc_client_get_stats(ScClient *client, ScStats *out_stats);
void sc_client_disconnect(ScClient *client);

/* Drop volatile in-memory 0-RTT tickets for a host (e.g. after revoke/re-pair) */
void sc_clear_ticket_cache(const uint8_t host_id[16]);

#ifdef __cplusplus
}
#endif

#endif /* STREAM_CLIENT_CORE_H */
