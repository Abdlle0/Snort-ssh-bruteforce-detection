import re



with open("/var/log/snort/alert", "r") as file:
    lines = file.readlines()
for line in lines:

    patterns = (
        r"((?P<time>[\d/\-:.]+)(?:\s+\[\*+\]\s))"
        r"\[\d:(?P<sid>[\d]+):\d\]\s"
        r"((?P<alertM>.*)(?:\s+\[\*+\]\s))"
        r"(\[(?P<priority>.*)\]\s)"
        r"(\{(?P<protocol>.*)\}\s)"
        r"((?P<source>[\d.:]+)\s(?:->)\s)"
        r"((?P<destination>[\d.:]+))"

    )

    m = re.search(patterns, line)
    if m:
        print(m.group("time"))
        print(m.group("sid"))
        print(m.group("alertM"))
        print(m.group("priority"))
        print(m.group("protocol"))
        print(m.group("source"))
        print(m.group("destination"))
    else:
        print("no match")