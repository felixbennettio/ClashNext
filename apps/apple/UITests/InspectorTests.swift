import XCTest

final class InspectorTests: XCTestCase {
    @MainActor
    private func capture(_ name: String, app: XCUIApplication) {
        let attachment = XCTAttachment(screenshot: app.screenshot())
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
    }

    @MainActor
    private func tapMakingVisible(_ element: XCUIElement, in app: XCUIApplication) {
        if !element.isHittable {
            app.swipeUp()
        }
        if !element.isHittable {
            app.swipeDown()
        }
        XCTAssertTrue(element.waitForExistence(timeout: 10))
        element.tap()
    }

    @MainActor
    private func selectTab(_ title: String, in app: XCUIApplication) throws {
        // Regular-width iPad tabs can be exposed outside XCUIElementTypeTabBar.
        let tab = try XCTUnwrap(app.descendants(matching: .any).matching(identifier: title)
            .allElementsBoundByIndex.first(where: { $0.isHittable }),
            "Missing tab \(title)\n\(app.debugDescription)")
        tab.tap()
    }

    @MainActor
    func testInstrumentWorkbenchDocumentPickerSampleRuntimeAndLiveTrace() throws {
        let app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(en)", "-AppleLocale", "en_US"]
        app.launch()

        // 1. Verify initial Signal Instrument dashboard renders and document picker opens/cancels cleanly.
        try selectTab("配置", in: app)
        let openProfile = app.buttons["open-profile-button"].firstMatch
        let cancelButton = app.buttons["Cancel"].firstMatch
        for attempt in 0..<2 {
            XCTAssertTrue(openProfile.waitForExistence(timeout: 15))
            // The first simulator tap can finish without presenting the picker.
            // Retry only while the profile button is still visible and actionable.
            guard openProfile.isHittable else { break }
            openProfile.tap()
            if cancelButton.waitForExistence(timeout: attempt == 0 ? 8 : 15) { break }
        }
        guard cancelButton.exists else {
            XCTFail("Missing document picker Cancel button\n\(app.debugDescription)")
            return
        }
        capture("Document-picker", app: app)
        cancelButton.tap()
        XCTAssertTrue(openProfile.waitForExistence(timeout: 10))

        // 2. Load sanitized sample subscription and verify profile counts render.
        let loadSample = app.buttons["load-sample-profile"].firstMatch
        tapMakingVisible(loadSample, in: app)

        let countsSummary = app.staticTexts["profile-counts-summary"].firstMatch
        XCTAssertTrue(countsSummary.waitForExistence(timeout: 10))
        XCTAssertEqual(countsSummary.label, "4 Nodes · 3 Groups · 6 Rules")

        // 3. Start in-process Rust local Mixed runtime (`CNRuntimeHandle`) without VPN entitlements.
        try selectTab("首页", in: app)
        let toggleRuntime = app.buttons["toggle-local-runtime"].firstMatch
        tapMakingVisible(toggleRuntime, in: app)

        let runtimeBadge = app.staticTexts["local-runtime-active-badge"].firstMatch
        XCTAssertTrue(runtimeBadge.waitForExistence(timeout: 10))
        XCTAssertTrue(runtimeBadge.label.hasPrefix("LISTENING 127.0.0.1:"))

        capture("Loopback-listener", app: app)

        // 4. Switch routing mode (`Rule` -> `Global` -> `Rule`) and verify live mode state.
        let globalMode = app.buttons["mode-global"].firstMatch
        tapMakingVisible(globalMode, in: app)
        let modeReadout = app.staticTexts["active-mode-readout"].firstMatch
        XCTAssertTrue(modeReadout.waitForExistence(timeout: 5))
        XCTAssertEqual(modeReadout.label, "MODE: GLOBAL")

        let ruleMode = app.buttons["mode-rule"].firstMatch
        tapMakingVisible(ruleMode, in: app)
        XCTAssertEqual(modeReadout.label, "MODE: RULE")

        // 5. Navigate to Route Trace and evaluate `api.anthropic.com` against the live runtime.
        try selectTab("更多", in: app)

        let runTrace = app.buttons["run-trace-button"].firstMatch
        XCTAssertTrue(runTrace.waitForExistence(timeout: 10))
        runTrace.tap()

        let originBadge = app.staticTexts["trace-origin-badge"].firstMatch
        XCTAssertTrue(originBadge.waitForExistence(timeout: 10))
        XCTAssertTrue(originBadge.label.contains("OBSERVED"))

        let ruleSummary = app.staticTexts["trace-rule-summary"].firstMatch
        XCTAssertTrue(ruleSummary.waitForExistence(timeout: 10))
        XCTAssertTrue(ruleSummary.label.contains("DOMAIN-SUFFIX"))
        XCTAssertTrue(ruleSummary.label.contains("AI-Research"))

        capture("Live-route-trace", app: app)

        // 6. Verify Policy Groups plane renders live groups from Contract v2 snapshot.
        try selectTab("策略", in: app)
        XCTAssertTrue(app.staticTexts["Primary"].firstMatch.waitForExistence(timeout: 10))
    }
}
