# HTMLTableColElement.py

from .attr_property import attr_property
from .HTMLElement import HTMLElement


class HTMLTableColElement(HTMLElement):
    align = attr_property("align")
    ch = attr_property("char")
    chOff = attr_property("charoff")
    span = attr_property("span", int)
    vAlign = attr_property("valign")
    width = attr_property("width")

    def __init__(self, doc, tag):
        HTMLElement.__init__(self, doc, tag)
