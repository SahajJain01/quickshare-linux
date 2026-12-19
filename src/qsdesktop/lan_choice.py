"""Select a physical, up Linux LAN, without sending a network probe."""
from pathlib import Path


def inventory():
    metrics = {}
    try:
        routes = Path('/proc/net/route').read_text().splitlines()[1:]
    except (OSError, UnicodeError):
        routes = []
    for row in routes:
        parts = row.split()
        if len(parts) < 8 or parts[1] != '00000000' or parts[7] != '00000000':
            continue
        try:
            flags, metric = int(parts[3], 16), int(parts[6])
        except ValueError:
            continue
        if flags & 1 and not flags & 0x200:
            metrics[parts[0]] = min(metric, metrics.get(parts[0], metric))
    result = {}
    for nic in Path('/sys/class/net').iterdir():
        try:
            if ((nic / 'device').exists() and (nic / 'type').read_text().strip() == '1'
                    and (nic / 'operstate').read_text().strip() == 'up'):
                result[nic.name] = metrics.get(nic.name, 2**32)
        except OSError:
            continue
    return result


def ranked(adapters):
    try:
        eligible = inventory()
    except OSError:
        return []
    return sorted((a for a in adapters if a.nice_name in eligible),
                  key=lambda a: (eligible[a.nice_name], a.nice_name))
