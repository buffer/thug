# HTMLBaseElement.py

from .attr_property import attr_property
from .HTMLElement import HTMLElement


class HTMLBaseElement(HTMLElement):
    href = attr_property("href")
    target = attr_property("target")

    def __init__(self, doc, tag):
        HTMLElement.__init__(self, doc, tag)
