# HTMLHeadElement.py

from .attr_property import attr_property
from .HTMLElement import HTMLElement


class HTMLHeadElement(HTMLElement):
    profile = attr_property("profile")

    def __init__(self, doc, tag):
        HTMLElement.__init__(self, doc, tag)
