import re
from textual.app import App, ComposeResult
from textual.widgets import Static,Header,Footer,DataTable, Input

patterns = (
    r"((?P<time>[\d/:.-]+)\s+\[\*\*\]\s+)"
    r"(\[\d+:(?P<sid>\d+):\d+\]\s+)"
    r"((?P<alertM>.*?)\s+\[\*\*\]\s+)"
    r"(\[Priority:\s*(?P<priority>\d+)\]\s+)"
    r"(\{(?P<protocol>\w+)\}\s+)"
    r"((?P<source>[\d.:]+)\s+->\s+)"
    r"((?P<destination>[\d.:]+))"
)
snortAlerts = []


class Dashboard(App):

    def newAlerts(self):
            self.newlog.seek(self.newlog.tell())
            lines = self.newlog.readlines()
            for line in lines:
                m = re.search(patterns, line)
                if m:
                    snortAlerts.append(m.groupdict())

            if lines:
                self.filteredTable()

    def compose(self) -> ComposeResult:
        yield Header()
        yield Input(placeholder="Filter by SID, IP, or message...")
        yield DataTable(cursor_type="row")
        yield Static("Select alert to view more details")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one(DataTable)
        self.filterInput = self.query_one(Input)
        self.detail = self.query_one(Static)
        table.add_columns("Time", "sid", "message", "source")
        for alert in snortAlerts:
            table.add_row(alert["time"], alert["sid"], alert["alertM"], alert["source"])

        self.filters = ""
        self.newlog = open("/var/log/snort/alert", "r")
        self.newlog.seek(0,2)
        self.set_interval(0.3, self.newAlerts)

    def filteredTable(self):
         table = self.query_one(DataTable)
         table.clear(columns=False)
         for position, alert in enumerate(snortAlerts):
              searchable = (
                   alert["sid"] + "" + alert["source"] + "" + alert["destination"] + "" + alert["alertM"]).lower()
              if self.filters in searchable:
                table.add_row(alert["time"],alert["sid"],alert["alertM"],alert["source"],key=str(position))
    def on_input_changed(self, event: Input.Changed):
        self.filters = event.value.lower()
        self.filteredTable()
    def on_data_table_row_selected(self, event: DataTable.RowSelected):
        position = int(event.row_key.value)
        selectedAlert = snortAlerts[position]

        source = selectedAlert["source"].split(":")
        sourceIP = source[0]
        sourcePort = source[1]

        destination = selectedAlert["destination"].split(":")
        desIP = destination[0]
        desPort = destination[1]

        self.detail.update(
        f"Time: {selectedAlert['time']}\n"
        f"SID: {selectedAlert['sid']}\n"
        f"Message: {selectedAlert['alertM']}\n"
        f"Priority: {selectedAlert['priority']}\n"
        f"Protocol: {selectedAlert['protocol']}\n"
        f"Source IP: {sourceIP}\n"
        f"Source Port: {sourcePort}\n"
        f"Destination IP: {desIP}\n"
        f"Destination Port: {desPort}"
    )


if __name__ == "__main__":
    app = Dashboard()
    app.run()