/* Moon Probe - one button and the answers. The shell feeds status, logText and the safe place. */
import QtQuick 2.0

Item {
    id: root
    property int safeX: 0
    property int safeY: 0
    property int safeWidth: 768
    property int safeHeight: 1024
    property int layoutState: 0
    property string status: "Join the Wi-Fi the PC is in, start tools\\server.py on it, then run."
    property string logText: ""
    signal fullScreenAsked()
    signal runAll()

    Rectangle { color: "#0e1116"; anchors.fill: parent }

    Rectangle {                                            // the full-screen ask, kept small and out of the way
        visible: layoutState != 4
        x: safeX + safeWidth - 96; y: safeY + 10; width: 86; height: 42; radius: 8
        color: fullma.containsMouse ? "#31405a" : "#222c3d"; border.color: "#4c9bd6"
        Text { anchors.centerIn: parent; text: "full"; color: "#cfe3ff"; font.pixelSize: 18 }
        MouseArea { id: fullma; anchors.fill: parent; hoverEnabled: true; onClicked: root.fullScreenAsked() }
    }

    Column {
        id: col
        x: safeX + 18
        y: safeY + 14
        width: (safeWidth > 60 ? safeWidth : root.width) - 36
        spacing: 14

        Text {
            text: "Moon Probe — can the unit's firewall carry a game stream?"
            color: "#cfe3ff"; font.pixelSize: 27; wrapMode: Text.WordWrap; width: parent.width
        }
        Text {
            text: status
            color: "#ffd98a"; font.pixelSize: 20; wrapMode: Text.WordWrap; width: parent.width
        }

        Rectangle {
            width: parent.width; height: 76; radius: 12
            color: runma.pressed ? "#173f26" : (runma.containsMouse ? "#2a6b3f" : "#1f5130")
            border.color: "#57d38a"
            Text { anchors.centerIn: parent; text: "Run the suite"; color: "white"; font.pixelSize: 28 }
            MouseArea { id: runma; anchors.fill: parent; hoverEnabled: true; onClicked: root.runAll() }
        }

        Rectangle {                                        // the answers
            id: logrect
            width: parent.width
            height: (safeY + safeHeight) - y - 18
            radius: 10; color: "#141a22"; border.color: "#26303e"
            Flickable {
                anchors.fill: parent; anchors.margins: 10
                contentHeight: logtxt.height; clip: true
                Text {
                    id: logtxt
                    width: parent.width
                    text: logText
                    color: "#9fd8a0"
                    font.family: "Courier New"
                    font.pixelSize: 15
                    wrapMode: Text.WrapAnywhere
                }
            }
        }
    }
}
