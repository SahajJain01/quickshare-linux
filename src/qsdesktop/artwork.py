"""Original vector artwork shared with the single-canvas design."""

import gi
gi.require_version('Gtk', '3.0')
from gi.repository import GdkPixbuf, Gtk

ART = {
    'mark': '<svg xmlns="http://www.w3.org/2000/svg" fill="none" stroke="none" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8" width=\'30\' height=\'30\' viewBox=\'0 0 36 36\'><path d=\'M5 21Q1 9 14 6L27 18\' stroke=\'#1664d9\' style=\'stroke-width:5\'/><path d=\'M31 15Q35 27 22 30L9 18\' stroke=\'#139779\' style=\'stroke-width:5\'/></svg>',
    'eye': '<svg xmlns="http://www.w3.org/2000/svg" fill="none" stroke="#1354a2" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8" width=\'18\' height=\'18\' viewBox=\'0 0 24 24\'><path d=\'M2 12Q12 -3 22 12Q12 27 2 12Z\'/><circle cx=\'12\' cy=\'12\' r=\'3\'/></svg>',
    'gear': '<svg xmlns="http://www.w3.org/2000/svg" fill="none" stroke="#37526c" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8" width=\'23\' height=\'23\' viewBox=\'0 0 24 24\'><path d=\'M4 6H9M15 6H20M4 18H12M18 18H20M4 12H6M12 12H20\'/><circle cx=\'12\' cy=\'6\' r=\'2.5\'/><circle cx=\'9\' cy=\'12\' r=\'2.5\'/><circle cx=\'15\' cy=\'18\' r=\'2.5\'/></svg>',
    'laptop': '<svg xmlns="http://www.w3.org/2000/svg" fill="none" stroke="none" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8" width=\'110\' height=\'87\' viewBox=\'0 0 110 87\'><rect x=\'13\' y=\'11\' width=\'84\' height=\'57\' rx=\'7\' fill=\'#fafcff\' stroke=\'#214777\' style=\'stroke-width:3\'/><rect x=\'19\' y=\'17\' width=\'72\' height=\'45\' rx=\'3\' fill=\'#bbdaff\' stroke=\'none\'/><path d=\'M21 58L40 39L52 51L64 42L89 61H21Z\' fill=\'#73aafa\' stroke=\'none\'/><path d=\'M5 69H105L100 75H10Z\' fill=\'#214777\' stroke=\'#214777\'/><circle cx=\'80\' cy=\'31\' r=\'17\' fill=\'#125ccb\' stroke=\'#eaf3ff\' style=\'stroke-width:3\'/><path d=\'M80 39V23M73 30L80 23L87 30\' stroke=\'white\' style=\'stroke-width:2.6\'/></svg>',
    'phone': '<svg xmlns="http://www.w3.org/2000/svg" fill="none" stroke="#006955" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8" width=\'32\' height=\'35\' viewBox=\'0 0 26 32\'><rect x=\'5\' y=\'2\' width=\'16\' height=\'28\' rx=\'3\'/><path d=\'M11 26H15\'/></svg>',
    'folder': '<svg xmlns="http://www.w3.org/2000/svg" fill="none" stroke="white" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8" width=\'20\' height=\'20\' viewBox=\'0 0 24 24\'><path d=\'M3 6Q3 4 5 4H10L13 7H20Q22 7 22 9V18Q22 20 20 20H5Q3 20 3 18Z\'/></svg>',
    'type': '<svg xmlns="http://www.w3.org/2000/svg" fill="none" stroke="#114e9a" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8" width=\'18\' height=\'18\' viewBox=\'0 0 24 24\'><path d=\'M4 8V5H20V8M12 5V20M8 20H16\'/></svg>',
    'refresh': '<svg xmlns="http://www.w3.org/2000/svg" fill="none" stroke="#114e9a" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8" width=\'18\' height=\'18\' viewBox=\'0 0 24 24\'><path d=\'M20 10A8 8 0 1 0 19 16M20 4V10H14\'/></svg>',
}


def image(key):
    loader = GdkPixbuf.PixbufLoader.new_with_type('svg')
    loader.write(ART[key].encode())
    loader.close()
    return Gtk.Image.new_from_pixbuf(loader.get_pixbuf())


RINGS = b"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 400" width="800" height="400">
<defs><linearGradient id="fade" x2="0" y2="1"><stop stop-color="#f6f9ff"/><stop offset=".11" stop-color="#f6f9ff" stop-opacity="0"/><stop offset=".89" stop-color="#f6f9ff" stop-opacity="0"/><stop offset="1" stop-color="#f6f9ff"/></linearGradient></defs>
<g fill="none" stroke="#d6e5f8"><circle cx="400" cy="200" r="315" stroke="#e7effa"/>
<circle cx="400" cy="200" r="228"/><circle cx="400" cy="200" r="140" fill="#eaf3ff"/></g>
<circle cx="101" cy="101" r="4.5" fill="#ffca68"/><circle cx="291" cy="112" r="4.5" fill="#8dbdff"/>
<circle cx="584" cy="335" r="4.5" fill="#72cbb7"/><rect width="800" height="400" fill="url(#fade)"/></svg>"""
class Orbits(Gtk.Image):
    """Scale artwork to its allocation without imposing a minimum window size."""
    def __init__(self):
        super().__init__()
        self.width = 0
        self.connect('size-allocate', self._resize)

    def do_get_preferred_width(self):
        return 0, 0

    def do_get_preferred_height(self):
        return 0, 0

    def _resize(self, widget, rect):
        width = min(1800, rect.width, rect.height * 2)
        if width == self.width or width < 2:
            return
        self.width = width
        loader = GdkPixbuf.PixbufLoader.new_with_type('svg')
        loader.set_size(width, width // 2)
        loader.write(RINGS)
        loader.close()
        self.set_from_pixbuf(loader.get_pixbuf())
