# -*- coding: utf-8 -*-
"""技术栈适配器基类。"""


class StackAdapter:
    key = "generic"
    label = "通用项目"
    language = ""

    def detect(self, project_dir):
        """返回是否命中该项目。"""
        return False

    def harden(self, project_dir, findings):
        """
        在 project_dir（输出副本）上就地叠加防护，返回统计 dict：
        {'stack', 'entry', 'artifacts', 'registered'}
        """
        return {"stack": self.key, "entry": None, "artifacts": [], "registered": False}
