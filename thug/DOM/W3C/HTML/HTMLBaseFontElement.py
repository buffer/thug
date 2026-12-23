# HTMLBaseFontElement.py

from .attr_property import attr_property
from .HTMLElement import HTMLElement


class HTMLBaseFontElement(HTMLElement):
    color = attr_property("color")
    face = attr_property("face")
    size = attr_property("size", int)

    def __init__(self, doc, tag):
        HTMLElement.__init__(self, doc, tag)
