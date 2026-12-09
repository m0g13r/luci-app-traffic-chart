# Go360 – RTP payload metadata and extra packets

RTP detection now stores the first payload type per direction, classifies the
standard static audio/video payload types, and tracks the EVS subtype cases
from nDPI 4.14. After RTP classification, a bounded extra-packet callback
continues until both directions have payload metadata or the 32-packet limit
is reached.

These are internal DPI-flow fields; the current Netify hand-off schema does
not export RTP payload/media metadata. Focused tests cover directional
metadata, EVS handling, callback completion, and the packet limit.
