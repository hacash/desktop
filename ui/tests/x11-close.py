import ctypes as c
import sys

class Event(c.Structure):
    _fields_ = [
        ('type', c.c_int), ('serial', c.c_ulong), ('send_event', c.c_int),
        ('display', c.c_void_p), ('window', c.c_ulong), ('message_type', c.c_ulong),
        ('format', c.c_int), ('data', c.c_long * 5),
    ]

x = c.CDLL('libX11.so.6')
x.XOpenDisplay.restype = c.c_void_p
x.XInternAtom.restype = c.c_ulong
x.XInternAtom.argtypes = [c.c_void_p, c.c_char_p, c.c_int]
x.XSendEvent.argtypes = [c.c_void_p, c.c_ulong, c.c_int, c.c_long, c.POINTER(Event)]
x.XCloseDisplay.argtypes = [c.c_void_p]
display = x.XOpenDisplay(None)
if not display:
    raise RuntimeError('Unable to open the test X11 display')
window = int(sys.argv[1], 0)
event = Event(type=33, display=display, window=window, message_type=x.XInternAtom(display, b'WM_PROTOCOLS', 0), format=32)
event.data[0] = x.XInternAtom(display, b'WM_DELETE_WINDOW', 0)
assert x.XSendEvent(display, window, 0, 0, c.byref(event))
x.XCloseDisplay(display)
