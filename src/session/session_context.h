/**
 * @file src/session/session_context.h
 * @brief Logind-backed graphical-session selection for PLANK.
 */
#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <sys/types.h>

namespace plank::session {
  // Private supervisor command: announce a confirmed greeter-to-user handoff,
  // then use the worker's normal shutdown path. Never a request from a client.
  inline constexpr std::string_view desktop_handoff_command = "PLANK-DESKTOP-HANDOFF-1";
  struct descriptor_t {
    std::string id;
    uid_t uid {};
    std::string seat;
    std::string type;
    std::string session_class;
    std::string state;
    bool active {};
    bool remote {};
  };

  struct environment_t {
    std::string display;
    std::string xauthority;
    std::string runtime_directory;
    std::string dbus_address;
    std::string pulse_server;
    std::string pulse_cookie;
  };

  struct update_t {
    std::uint64_t generation {};
    descriptor_t session;
    environment_t environment;
    std::string account_name {};  ///< Advisory name already resolved by the root supervisor.
  };

  /** @brief Public advisory desktop state; never an authorization decision. */
  struct occupancy_t {
    bool desktop_owned {};  ///< A confirmed user desktop owns the console.
    std::optional<std::string> account_name;  ///< Present only under administrator opt-in.
  };

  struct display_request_t {
    enum class action_t {
      acquire,
      activate,
      release,
    } action {action_t::acquire};
    std::string layout;
    std::string mode_1;
    std::string mode_2;
    uid_t account_uid {};
    int primary_output {-1};  ///< Optional primary connector side in left-to-right virtual order.
  };

  struct runtime_display_state_t {
    std::string layout;
    std::string mode_1;
    std::string mode_2;
    uid_t lease_uid {};
  };

  enum class display_request_status {
    submitted,
    wrong_user,
    unavailable,
    invalid,
  };

  enum class startup_layout_t {
    physical,
    virtual_display,
    invalid,
  };

  class supervisor_control_t {
  public:
    virtual ~supervisor_control_t() = default;
  };

  /** Return true only for a supported, local active seat0 session. */
  bool eligible_graphical_session(const descriptor_t &session);

  /** Return a UI-only stage when the active session matches the worker attachment. */
  std::string_view desktop_stage(const descriptor_t &attached, const descriptor_t &active);

  /** Query the confirmed worker stage; never grants desktop or authentication access. */
  std::string confirmed_desktop_stage();

  /** @brief Normalize a bounded advisory login name, stripping its directory realm. */
  std::optional<std::string> publishable_account_name(std::string_view name);

  /** @brief Combine one attachment and local logind observation without account lookup. */
  occupancy_t desktop_occupancy(const update_t &attached, const descriptor_t &active,
                                bool publish_name);

  /** @brief Read advisory occupancy using local logind state and cached attachment metadata. */
  occupancy_t confirmed_desktop_occupancy(bool publish_name);

  /** Query one logind session. */
  std::optional<descriptor_t> describe(std::string_view session_id);

  /** Query and validate the currently active session on seat0. */
  std::optional<descriptor_t> active_seat0_graphical_session();

  /** Return true for a local seat0 X11 GDM greeter that may be brought to the foreground. */
  bool recoverable_greeter_session(const descriptor_t &session);

  /** One logind session on seat0 together with its virtual terminal (0 when it has none). */
  struct seat_session_t {
    descriptor_t session;
    unsigned vt {};
  };

  /** Everything the seat0 recovery decision needs; no logind access happens past this point. */
  struct seat_snapshot_t {
    std::optional<descriptor_t> active;  ///< The seat's ActiveSession, empty when there is none.
    std::optional<unsigned> active_vt;  ///< The VT currently shown, empty when unknown.
    bool active_vt_has_getty {};  ///< A getty runs on that VT (a text console is in front).
    std::vector<seat_session_t> sessions;  ///< Every session on seat0.
    unsigned login_vt {1};  ///< The GDM login VT (default 1).
  };

  struct seat_recovery_t {
    enum class action_t {
      none,
      activate_greeter,
      switch_vt,
    } action {action_t::none};
    std::string session_id;  ///< Greeter to activate.
    unsigned vt {};  ///< VT to switch to.
    /** Set with action none when the seat is stuck but nothing may be done; log it once. */
    bool stuck_without_action {};
  };

  /**
   * Decide how to bring a stuck seat0 back to a login screen. Pure function.
   * The seat is stuck only when its active session is empty or closing, the
   * VT in front is not a getty, and no live session owns that VT. Then a local
   * x11 greeter is activated, else the login VT is selected unless a live
   * session owns it. Never displaces a desktop or a text console.
   * Known limit: a VT held by something that has no logind session (for
   * example a bare X server) is not detected and may be switched away from.
   */
  seat_recovery_t plan_seat0_recovery(const seat_snapshot_t &snapshot);

  /**
   * Requires the stuck state to hold for a grace period across two or more
   * observations before acting, so a single snapshot never triggers a switch.
   */
  struct recovery_gate_t {
    std::optional<std::chrono::steady_clock::time_point> stuck_since;
    /** Record one plan; true when the seat has been stuck for at least `grace`. */
    bool observe(const seat_recovery_t &plan, std::chrono::steady_clock::time_point now,
                 std::chrono::steady_clock::duration grace);
  };

  /**
   * Read seat0 from logind and /sys. The getty flag is left false for the
   * caller to fill in. Empty when any part is unreadable (never guess).
   */
  std::optional<seat_snapshot_t> read_seat0_snapshot();

  /**
   * Find DISPLAY and Xauthority in a process belonging to the selected
   * logind session. Only a small environment whitelist is returned.
   */
  std::optional<environment_t> discover_environment(const descriptor_t &session);

  /** Authorize an account against the supervisor-controlled active seat0 session. */
  bool supervisor_attests_account_for_active_seat0(uid_t account_uid);

  /** Encode or decode one bounded supervisor desktop-attachment update. */
  std::string session_update_message(const update_t &update);
  std::optional<update_t> parse_session_update(std::string_view message);

  /** Encode or decode one bounded worker-to-supervisor display request. */
  std::string display_request_message(const display_request_t &request);
  std::optional<display_request_t> parse_display_request(std::string_view message);

  /** Encode, decode, or read the supervisor-owned live display-layout marker. */
  std::string runtime_display_state_message(const runtime_display_state_t &state);
  std::optional<runtime_display_state_t> parse_runtime_display_state(
    std::string_view message
  );
  std::optional<runtime_display_state_t> read_runtime_display_state(
    std::string_view path
  );

  /** Read the intended secondary-monitor visibility from an owned Xorg overlay. */
  std::optional<bool> secondary_output_visible_from_overlay(std::string_view overlay);

  /** Read the administrator-owned startup display policy; malformed input fails closed. */
  startup_layout_t configured_startup_layout(std::string_view config_path);

  /** Request a display transition from GDM or the authenticated user's desktop. */
  display_request_status request_display_transition(const display_request_t &request);

  /** Mark a temporary physical-display lease active once native setup allocates its stream. */
  display_request_status activate_display_lease(uid_t account_uid);

  /** Release a temporary physical-display lease when its final stream ends. */
  display_request_status release_display_lease(uid_t account_uid);

  /** Begin monitoring the inherited, root-authenticated supervisor channel. */
  std::unique_ptr<supervisor_control_t> start_supervisor_control(
    std::function<void(std::uint64_t)> on_reattach,
    std::function<void()> on_desktop_handoff = {}
  );

  /** Return the most recently accepted desktop attachment generation. */
  std::uint64_t desktop_generation();
}  // namespace plank::session
