# HTMLModElement.py

from .attr_property import attr_property
from .HTMLElement import HTMLElement


class HTMLModElement(HTMLElement):
    cite = attr_property("cite")
    dateTime = attr_property("datetime")

    def __init__(self, doc, tag):
        HTMLElement.__init__(self, doc, tag)
