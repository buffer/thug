# HTMLDListElement.py

from .attr_property import attr_property
from .HTMLElement import HTMLElement


class HTMLDListElement(HTMLElement):
    compact = attr_property("compact", bool)

    def __init__(self, doc, tag):
        HTMLElement.__init__(self, doc, tag)
