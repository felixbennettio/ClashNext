import XCTest

final class InspectorTests: XCTestCase {
    @MainActor
    func testOpensDocumentPicker() {
        let app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(en)", "-AppleLocale", "en_US"]
        app.launch()
        XCTAssertTrue(app.staticTexts["Profile inspector"].waitForExistence(timeout: 15))
        let open = app.buttons["Open YAML…"]
        XCTAssertTrue(open.isHittable)
        open.tap()
        XCTAssertTrue(app.buttons["Cancel"].waitForExistence(timeout: 15))
        app.buttons["Cancel"].tap()
        XCTAssertTrue(open.waitForExistence(timeout: 10))
    }
}
