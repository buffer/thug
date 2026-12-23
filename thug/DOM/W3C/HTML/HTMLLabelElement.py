# HTMLLabelElement.py

from .attr_property import attr_property
from .form_property import form_property
from .HTMLElement import HTMLElement


class HTMLLabelElement(HTMLElement):
    accessKey = attr_property("accesskey")
    form = form_property()
    htmlFor = attr_property("for")

    def __init__(self, doc, tag):
        HTMLElement.__init__(self, doc, tag)
