"""Explicit, one-record Chat Completions requests using the standard library."""

import ipaddress
import json
from urllib import request, error
from urllib.parse import urlsplit


def address_class(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return "未知"
    return f"IPv{address.version} " + ("全局地址" if address.is_global else "非全局地址")


def summary(row):
    hit, _, rule, src, dst, frame, _ = row
    return {"本机记录编号": hit, "帧号": frame, "规则类型": rule.split("=")[0],
            "源地址类别": address_class(src), "目的地址类别": address_class(dst)}


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def explain(endpoint, model, key, fields, english=False):
    url = urlsplit(endpoint)
    if url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment:
        raise ValueError("请输入完整的 HTTPS 接口地址，不可在地址中放入密钥。")
    if not model.strip() or not key.strip():
        raise ValueError("请填写模型名和 API Key。")
    body = {"model": model, "messages": [
        {"role": "system", "content": ("Explain this network rule match in plain English. Cite the hit ID and frame number. Separate observations, unknowns and one local check. Never infer malicious intent or unobserved fields." if english else "用简明中文解释这一条流量规则命中。分别说明可见事实、未知项和一个本机核查步骤。引用记录编号及帧号。缺少字段时不要推断域名、进程、DNS错误码或恶意性。")},
        {"role": "user", "content": json.dumps(fields, ensure_ascii=False)}]}
    req = request.Request(endpoint, data=json.dumps(body).encode(), headers={
        "Authorization": "Bearer " + key, "Content-Type": "application/json"})
    try:
        with request.build_opener(NoRedirect()).open(req, timeout=35) as resp:
            raw = resp.read(262145)
            if len(raw) > 262144:
                raise ValueError("API 响应过大。")
        content = json.loads(raw)["choices"][0]["message"]["content"]
        if not isinstance(content, str) or not content.strip():
            raise ValueError("API 返回了空解释。")
        return content
    except error.HTTPError as exc:
        raise ValueError(f"API 返回 HTTP {exc.code}，请检查接口、模型、额度及密钥权限。") from None
    except (KeyError, IndexError, TypeError, json.JSONDecodeError):
        raise ValueError("接口返回的格式与 Chat Completions 不兼容。") from None
