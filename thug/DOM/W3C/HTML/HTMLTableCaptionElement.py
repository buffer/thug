# HTMLTableCaptionElement.py

from .attr_property import attr_property
from .HTMLElement import HTMLElement


class HTMLTableCaptionElement(HTMLElement):
    align = attr_property("align")

    def __init__(self, doc, tag):
        HTMLElement.__init__(self, doc, tag)
