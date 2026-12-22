# HTMLTableCaptionElement.py

from .HTMLElement import HTMLElement
from .attr_property import attr_property


class HTMLTableCaptionElement(HTMLElement):
    align = attr_property("align")

    def __init__(self, doc, tag):
        HTMLElement.__init__(self, doc, tag)
