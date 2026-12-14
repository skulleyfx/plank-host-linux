/**
 * @file tests/unit/test_session_context.cpp
 * @brief Security policy tests for PLANK logind session selection.
 */
#include <gtest/gtest.h>

#include <chrono>

#include "src/session/session_context.h"

namespace session = plank::session;

namespace {
  session::descriptor_t valid_session() {
    return {
      "c7",
      1000,
      "seat0",
      "x11",
      "user",
      "active",
      true,
      false,
    };
  }

  session::update_t valid_update() {
    return {
      7,
      valid_session(),
      {":0", "/run/user/1000/gdm/Xauthority", "/run/user/1000",
       "unix:path=/run/user/1000/bus", "unix:/run/user/1000/pulse/native",
       "/home/test/.config/pulse/cookie"},
    };
  }
}  // namespace

TEST(SessionContext, AcceptsActiveLocalSeat0UserAndGreeter) {
  auto descriptor = valid_session();
  EXPECT_TRUE(session::eligible_graphical_session(descriptor));

  descriptor.session_class = "greeter";
  EXPECT_TRUE(session::eligible_graphical_session(descriptor));
}

TEST(SessionContext, RejectsInactiveRemoteOrNonSeat0Sessions) {
  auto descriptor = valid_session();
  descriptor.active = false;
  EXPECT_FALSE(session::eligible_graphical_session(descriptor));

  descriptor = valid_session();
  descriptor.remote = true;
  EXPECT_FALSE(session::eligible_graphical_session(descriptor));

  descriptor = valid_session();
  descriptor.seat = "seat1";
  EXPECT_FALSE(session::eligible_graphical_session(descriptor));

  descriptor = valid_session();
  descriptor.state = "closing";
  EXPECT_FALSE(session::eligible_graphical_session(descriptor));
}

TEST(SessionContext, RejectsUnsupportedSessionTypesAndClasses) {
  auto descriptor = valid_session();
  descriptor.type = "tty";
  EXPECT_FALSE(session::eligible_graphical_session(descriptor));

  descriptor = valid_session();
  descriptor.type = "wayland";
  EXPECT_FALSE(session::eligible_graphical_session(descriptor));

  descriptor = valid_session();
  descriptor.session_class = "lock-screen";
  EXPECT_FALSE(session::eligible_graphical_session(descriptor));
}

TEST(SessionContext, RoundTripsBoundedDesktopUpdates) {
  const auto update = valid_update();
  const auto message = session::session_update_message(update);
  const auto parsed = session::parse_session_update(message);
  ASSERT_TRUE(parsed);
  EXPECT_EQ(parsed->generation, update.generation);
  EXPECT_EQ(parsed->session.id, update.session.id);
  EXPECT_EQ(parsed->session.uid, update.session.uid);
  EXPECT_EQ(parsed->environment.display, update.environment.display);
  EXPECT_EQ(parsed->environment.pulse_cookie, update.environment.pulse_cookie);
}

TEST(SessionContext, RejectsMalformedOrIneligibleDesktopUpdates) {
  auto update = valid_update();
  auto message = session::session_update_message(update);
  ASSERT_FALSE(message.empty());
  message.pop_back();
  EXPECT_FALSE(session::parse_session_update(message));

  update.session.remote = true;
  EXPECT_TRUE(session::session_update_message(update).empty());

  update = valid_update();
  update.generation = 0;
  EXPECT_TRUE(session::session_update_message(update).empty());
}

TEST(SessionContext, RoundTripsBoundedDisplayRequests) {
  const session::display_request_t single {
    session::display_request_t::action_t::acquire,
    "single", "2560x1600", {}, 1000
  };
  const auto singleMessage = session::display_request_message(single);
  const auto parsedSingle = session::parse_display_request(singleMessage);
  ASSERT_TRUE(parsedSingle);
  EXPECT_EQ(parsedSingle->layout, single.layout);
  EXPECT_EQ(parsedSingle->mode_1, single.mode_1);
  EXPECT_TRUE(parsedSingle->mode_2.empty());
  EXPECT_EQ(parsedSingle->account_uid, single.account_uid);

  const session::display_request_t dual {
    session::display_request_t::action_t::acquire,
    "dual-horizontal", "4096x2160", "1024x2160", 1000
  };
  const auto parsedDual = session::parse_display_request(
    session::display_request_message(dual)
  );
  ASSERT_TRUE(parsedDual);
  EXPECT_EQ(parsedDual->mode_2, dual.mode_2);

  for (const auto action : {
         session::display_request_t::action_t::activate,
         session::display_request_t::action_t::release,
       }) {
    const session::display_request_t control {action, {}, {}, {}, 1000};
    const auto parsed = session::parse_display_request(
      session::display_request_message(control)
    );
    ASSERT_TRUE(parsed);
    EXPECT_EQ(parsed->action, action);
    EXPECT_EQ(parsed->account_uid, 1000U);
  }
}

TEST(SessionContext, RejectsMalformedDisplayRequests) {
  EXPECT_TRUE(session::display_request_message(
    {session::display_request_t::action_t::acquire,
     "single", "1280x720", {}, 1000}
  ).empty());
  EXPECT_TRUE(session::display_request_message(
    {session::display_request_t::action_t::acquire,
     "single", "2560x1600", "1024x2160", 1000}
  ).empty());
  EXPECT_TRUE(session::display_request_message(
    {session::display_request_t::action_t::acquire,
     "dual-horizontal", "4096x2160", {}, 1000}
  ).empty());
  EXPECT_FALSE(session::display_request_message(
    {session::display_request_t::action_t::acquire,
     "dual-horizontal", "4096x2160", "1280x2160", 1000}
  ).empty());
  EXPECT_TRUE(session::display_request_message(
    {session::display_request_t::action_t::acquire,
     "single", "2560x1600", {}, 0}
  ).empty());
  auto truncated = session::display_request_message(
    {session::display_request_t::action_t::acquire,
     "single", "2560x1600", {}, 1000}
  );
  ASSERT_FALSE(truncated.empty());
  truncated.pop_back();
  EXPECT_FALSE(session::parse_display_request(truncated));
}

TEST(SessionContext, RoundTripsVirtualPrimaryAndRejectsInvalidIndices) {
  session::display_request_t request {session::display_request_t::action_t::acquire,
    "dual-horizontal", "1920x1200", "2560x1440", 1000, 1};
  const auto parsed = session::parse_display_request(session::display_request_message(request));
  ASSERT_TRUE(parsed);
  EXPECT_EQ(parsed->primary_output, 1);
  for (int invalid : {-2, 2, 100}) {
    request.primary_output = invalid;
    EXPECT_TRUE(session::display_request_message(request).empty());
  }
  request.primary_output = 1;
  request.layout = "single";
  request.mode_2.clear();
  EXPECT_TRUE(session::display_request_message(request).empty());
  request.action = session::display_request_t::action_t::release;
  request.layout.clear();
  request.mode_1.clear();
  EXPECT_TRUE(session::display_request_message(request).empty());
}

TEST(SessionContext, RoundTripsTemporaryRuntimeDisplayState) {
  const session::runtime_display_state_t state {
    "dual-horizontal", "3840x2160", "1280x2160", 1000
  };
  const auto message = session::runtime_display_state_message(state);
  const auto parsed = session::parse_runtime_display_state(message);
  ASSERT_TRUE(parsed);
  EXPECT_EQ(parsed->layout, state.layout);
  EXPECT_EQ(parsed->mode_1, state.mode_1);
  EXPECT_EQ(parsed->mode_2, state.mode_2);
  EXPECT_EQ(parsed->lease_uid, state.lease_uid);

  auto truncated = message;
  truncated.pop_back();
  EXPECT_FALSE(session::parse_runtime_display_state(truncated));
  EXPECT_TRUE(session::runtime_display_state_message(
    {"single", "1280x1024", {}, 1000}
  ).empty());
}

TEST(SessionContext, ReadsSecondaryVisibilityFromOwnedOverlay) {
  constexpr std::string_view prefix =
    "# Generated by PLANK; do not edit.\n"
    "Section \"Device\"\n";
  EXPECT_EQ(session::secondary_output_visible_from_overlay(
              std::string {prefix} +
              "  Option \"MetaModes\" \"DFP-0: 2560x2160 +0+0, DFP-2: NULL\"\n"),
            false);
  EXPECT_EQ(session::secondary_output_visible_from_overlay(
              std::string {prefix} +
              "  Option \"MetaModes\" \"DFP-0: 4096x2160 +0+0, DFP-2: 1024x2160 +4096+0\"\n"),
            true);
  EXPECT_FALSE(session::secondary_output_visible_from_overlay(
                 "# foreign configuration\nOption \"MetaModes\" \"DFP-2: NULL\"\n")
                 .has_value());
}

TEST(SessionContext, RecoversOnlyLocalSeat0X11Greeters) {
  auto descriptor = valid_session();
  descriptor.session_class = "greeter";
  descriptor.active = false;
  descriptor.state = "online";
  EXPECT_TRUE(session::recoverable_greeter_session(descriptor));

  descriptor.state = "closing";
  EXPECT_FALSE(session::recoverable_greeter_session(descriptor));

  descriptor = valid_session();
  descriptor.state = "online";
  EXPECT_FALSE(session::recoverable_greeter_session(descriptor));

  descriptor.session_class = "greeter";
  descriptor.remote = true;
  EXPECT_FALSE(session::recoverable_greeter_session(descriptor));

  descriptor.remote = false;
  descriptor.seat = "seat1";
  EXPECT_FALSE(session::recoverable_greeter_session(descriptor));

  descriptor.seat = "seat0";
  descriptor.type = "wayland";
  EXPECT_FALSE(session::recoverable_greeter_session(descriptor));
}

namespace {
  session::seat_session_t seat_session(std::string id, std::string session_class, std::string state,
                                       unsigned vt, std::string type = "x11") {
    auto descriptor = valid_session();
    descriptor.id = std::move(id);
    descriptor.session_class = std::move(session_class);
    descriptor.state = std::move(state);
    descriptor.type = std::move(type);
    descriptor.active = descriptor.state == "active";
    return {descriptor, vt};
  }

  /// Seat stuck on dead VT 3: no active session, no getty, nothing alive on VT 3.
  session::seat_snapshot_t stuck_seat() {
    session::seat_snapshot_t snapshot;
    snapshot.active_vt = 3;
    snapshot.sessions.push_back(seat_session("c9", "user", "closing", 3));
    return snapshot;
  }
}  // namespace

TEST(SessionContext, StuckSeatWithGreeterActivatesTheGreeter) {
  auto snapshot = stuck_seat();
  snapshot.sessions.push_back(seat_session("c1", "user", "active", 2));  // someone else's desktop is not a greeter
  snapshot.sessions.back().session.active = false;
  snapshot.sessions.back().session.state = "online";
  snapshot.sessions.push_back(seat_session("c2", "greeter", "online", 1));

  const auto plan = session::plan_seat0_recovery(snapshot);
  EXPECT_EQ(plan.action, session::seat_recovery_t::action_t::activate_greeter);
  EXPECT_EQ(plan.session_id, "c2");
}

TEST(SessionContext, StuckSeatWithClosingActiveSessionIsStuckToo) {
  auto snapshot = stuck_seat();
  snapshot.active = seat_session("c9", "user", "closing", 3).session;
  snapshot.sessions.push_back(seat_session("c2", "greeter", "online", 1));
  EXPECT_EQ(session::plan_seat0_recovery(snapshot).action,
            session::seat_recovery_t::action_t::activate_greeter);
}

TEST(SessionContext, StuckSeatWithoutGreeterSwitchesToLoginVt) {
  const auto plan = session::plan_seat0_recovery(stuck_seat());
  EXPECT_EQ(plan.action, session::seat_recovery_t::action_t::switch_vt);
  EXPECT_EQ(plan.vt, 1u);
}

TEST(SessionContext, StuckSeatIgnoresClosingRemoteAndNonX11Greeters) {
  auto snapshot = stuck_seat();
  snapshot.sessions.push_back(seat_session("c2", "greeter", "closing", 1));
  snapshot.sessions.push_back(seat_session("c3", "greeter", "online", 0, "wayland"));
  snapshot.sessions.push_back(seat_session("c8", "greeter", "online", 0));
  snapshot.sessions.back().session.remote = true;
  const auto plan = session::plan_seat0_recovery(snapshot);
  EXPECT_EQ(plan.action, session::seat_recovery_t::action_t::switch_vt);
}

TEST(SessionContext, ClosingActiveSessionThatIsTheGreeterIsNotReactivated) {
  auto snapshot = stuck_seat();
  snapshot.sessions.clear();
  snapshot.active = seat_session("c2", "greeter", "closing", 3).session;
  snapshot.sessions.push_back({*snapshot.active, 3});
  EXPECT_EQ(session::plan_seat0_recovery(snapshot).action,
            session::seat_recovery_t::action_t::switch_vt);
}

TEST(SessionContext, FrontVtZeroMeansNoAction) {
  auto snapshot = stuck_seat();
  snapshot.active_vt = 0;
  EXPECT_EQ(session::plan_seat0_recovery(snapshot).action,
            session::seat_recovery_t::action_t::none);
}

TEST(SessionContext, NonActiveLiveSessionOnFrontVtBlocksEvenWithGreeter) {
  auto snapshot = stuck_seat();
  snapshot.sessions.push_back(seat_session("c5", "user", "online", 3));
  snapshot.sessions.push_back(seat_session("c2", "greeter", "online", 1));
  const auto plan = session::plan_seat0_recovery(snapshot);
  EXPECT_EQ(plan.action, session::seat_recovery_t::action_t::none);
  EXPECT_FALSE(plan.stuck_without_action);
}

TEST(SessionContext, RecoveryGateNeedsASecondObservationAfterTheGrace) {
  using clock = std::chrono::steady_clock;
  const auto grace = std::chrono::seconds {5};
  const auto start = clock::time_point {} + std::chrono::hours {1};
  const auto stuck = session::plan_seat0_recovery(stuck_seat());
  session::recovery_gate_t gate;
  EXPECT_FALSE(gate.observe(stuck, start, grace));
  EXPECT_FALSE(gate.observe(stuck, start + std::chrono::seconds {4}, grace));
  EXPECT_TRUE(gate.observe(stuck, start + std::chrono::seconds {5}, grace));
}

TEST(SessionContext, RecoveryGateResetsWhenTheSeatIsNotStuck) {
  using clock = std::chrono::steady_clock;
  const auto grace = std::chrono::seconds {5};
  const auto start = clock::time_point {} + std::chrono::hours {1};
  const auto stuck = session::plan_seat0_recovery(stuck_seat());
  session::recovery_gate_t gate;
  EXPECT_FALSE(gate.observe(stuck, start, grace));
  EXPECT_FALSE(gate.observe(session::seat_recovery_t {}, start + std::chrono::seconds {3}, grace));
  EXPECT_FALSE(gate.observe(stuck, start + std::chrono::seconds {6}, grace));
  EXPECT_FALSE(gate.observe(stuck, start + std::chrono::seconds {10}, grace));
  EXPECT_TRUE(gate.observe(stuck, start + std::chrono::seconds {11}, grace));
}

TEST(SessionContext, RecoveryGateResetAfterActingNeedsFreshObservations) {
  using clock = std::chrono::steady_clock;
  const auto grace = std::chrono::seconds {5};
  const auto start = clock::time_point {} + std::chrono::hours {1};
  const auto stuck = session::plan_seat0_recovery(stuck_seat());
  session::recovery_gate_t gate;
  EXPECT_FALSE(gate.observe(stuck, start, grace));
  EXPECT_TRUE(gate.observe(stuck, start + grace, grace));
  gate = {};  // what the supervisor does after acting
  EXPECT_FALSE(gate.observe(stuck, start + std::chrono::seconds {20}, grace));
  EXPECT_TRUE(gate.observe(stuck, start + std::chrono::seconds {25}, grace));
}

TEST(SessionContext, RecoveryGateCountsStuckWithoutActionToo) {
  using clock = std::chrono::steady_clock;
  session::seat_recovery_t plan;
  plan.stuck_without_action = true;
  session::recovery_gate_t gate;
  const auto start = clock::time_point {};
  EXPECT_FALSE(gate.observe(plan, start, std::chrono::seconds {5}));
  EXPECT_TRUE(gate.observe(plan, start + std::chrono::seconds {5}, std::chrono::seconds {5}));
}

TEST(SessionContext, LoginVtOwnedByLiveSessionIsLeftAlone) {
  auto snapshot = stuck_seat();
  snapshot.sessions.push_back(seat_session("c4", "user", "online", 1));
  const auto plan = session::plan_seat0_recovery(snapshot);
  EXPECT_EQ(plan.action, session::seat_recovery_t::action_t::none);
  EXPECT_TRUE(plan.stuck_without_action);
}

TEST(SessionContext, ClosingSessionOnLoginVtDoesNotBlockTheSwitch) {
  auto snapshot = stuck_seat();
  snapshot.sessions.push_back(seat_session("c4", "user", "closing", 1));
  EXPECT_EQ(session::plan_seat0_recovery(snapshot).action,
            session::seat_recovery_t::action_t::switch_vt);
}

TEST(SessionContext, AlreadyOnLoginVtWithoutGreeterHasNothingToSwitchTo) {
  session::seat_snapshot_t snapshot;
  snapshot.active_vt = 1;
  const auto plan = session::plan_seat0_recovery(snapshot);
  EXPECT_EQ(plan.action, session::seat_recovery_t::action_t::none);
  EXPECT_TRUE(plan.stuck_without_action);
}

TEST(SessionContext, TextConsoleGettyIsNeverLeft) {
  auto snapshot = stuck_seat();
  snapshot.active_vt_has_getty = true;
  snapshot.sessions.push_back(seat_session("c2", "greeter", "online", 1));
  const auto plan = session::plan_seat0_recovery(snapshot);
  EXPECT_EQ(plan.action, session::seat_recovery_t::action_t::none);
  EXPECT_FALSE(plan.stuck_without_action);
}

TEST(SessionContext, LiveSessionOnTheFrontVtMeansNotStuck) {
  auto snapshot = stuck_seat();
  snapshot.sessions.push_back(seat_session("c5", "user", "online", 3, "tty"));
  EXPECT_EQ(session::plan_seat0_recovery(snapshot).action,
            session::seat_recovery_t::action_t::none);
}

TEST(SessionContext, LiveActiveSessionMeansNoAction) {
  auto snapshot = stuck_seat();
  snapshot.active = seat_session("c6", "user", "active", 3).session;
  snapshot.sessions.push_back(seat_session("c2", "greeter", "online", 1));
  const auto plan = session::plan_seat0_recovery(snapshot);
  EXPECT_EQ(plan.action, session::seat_recovery_t::action_t::none);
  EXPECT_FALSE(plan.stuck_without_action);
}

TEST(SessionContext, UnknownFrontVtMeansNoAction) {
  auto snapshot = stuck_seat();
  snapshot.active_vt.reset();
  EXPECT_EQ(session::plan_seat0_recovery(snapshot).action,
            session::seat_recovery_t::action_t::none);
}
