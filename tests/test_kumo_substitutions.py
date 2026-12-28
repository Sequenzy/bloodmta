"""Offline contract for the optional single-recipient substitution pass."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from kumo_substitutions import render


FROM = {"email": "news@example.org", "name": "Café"}
TO = {"email": "Maya+test@Example.net"}


def job(text="{{email}}", **changes):
    return {"template_dialect": "Jinja", "envelope_sender": "bounce@example.org",
            "recipients": [TO.copy()], "content": {"from": FROM.copy(), "text_body": text}, **changes}


class TestSubstitutions(unittest.TestCase):
    def test_return_fresh_static_job_and_precedence(self):
        recipient = TO | {"name": "Maya Lee"}
        request = job(substitutions={"name": "glob", "email": "glob", "to_header": "glob",
                                     "item": "glob", "offer": "Spring"},
                      recipients=[recipient | {"substitutions": {"item": "SKU 2"}}],
                      content={"from": FROM.copy(), "reply_to": {"email": "help@example.org"},
                               "subject": "{{ offer }} {{item}}",
                               "text_body": "{{ name }} / {{email}} / {{ to_header }}",
                               "html_body": "<p>{{item}}</p>"}, deferred_generation=True, deferred_spool=False)
        original = deepcopy(request)
        expected = job(template_dialect="Static", recipients=[recipient],
                       content={"from": FROM, "reply_to": {"email": "help@example.org"},
                                "subject": "Spring SKU 2", "html_body": "<p>SKU 2</p>",
                                "text_body": 'Maya Lee / Maya+test@Example.net / '
                                             '"Maya Lee" <Maya+test@Example.net>'},
                       deferred_generation=True, deferred_spool=False)
        result = render(request)
        self.assertEqual(result, expected)
        self.assertEqual(render(request), expected)
        result["recipients"][0].clear()
        result["content"]["from"].clear()
        result["content"]["reply_to"].clear()
        self.assertEqual(request, original)
        self.assertRaises(ValueError, render, expected)

    def test_overrides_only_affect_the_expansion(self):
        request = job("{{email}} {{name}} {{to_header}}", recipients=[
            TO | {"name": "Žan", "substitutions": {"name": "A", "email": "B", "to_header": "C"}}])
        result = render(request)
        self.assertEqual(result["content"]["text_body"], "B A C")
        self.assertEqual(result["recipients"], [TO | {"name": "Žan"}])
        request = job("{{name}} {{to_header}}", substitutions={"name": "friend"})
        self.assertEqual(render(request)["content"]["text_body"], "friend <Maya+test@Example.net>")
        request["recipients"][0]["name"] = "Lee"
        request["recipients"][0]["substitutions"] = {"name": "Reader"}
        self.assertEqual(render(request)["content"]["text_body"], "Reader Lee <Maya+test@Example.net>")
        self.assertRaises(ValueError, render, job("{{name}}"))

    def test_to_header_folding_and_quoting(self):
        def display(name):
            return job("{{to_header}}", recipients=[TO | {"name": name}])

        self.assertEqual(render(display('M "A" \\ Lee'))["content"]["text_body"],
                         r'"M \"A\" \\ Lee" <Maya+test@Example.net>')
        longest = "a" * (75 - len(" <Maya+test@Example.net>"))
        self.assertEqual(len(render(display(longest))["content"]["text_body"]), 75)
        for name in (longest + "a", "", "José"):
            self.assertRaises(ValueError, render, display(name))

    def test_html_escapes_only_the_values(self):
        value = '''A & <b>"O'Neil"</b> / &amp; = 🌍'''
        escaped = "A &amp; &lt;b&gt;&quot;O&#x27;Neil&quot;&lt;&#x2f;b&gt; &#x2f; &amp;amp; = 🌍"
        request = job("{{ x }}", substitutions={"x": value})
        markup = '<!doctype html><P class="news"><a href="https://e.test/">A &amp; {{x}}</a></P>'
        request["content"].update(subject="Welcome {{x}}", html_body=markup)
        content = render(request)["content"]
        self.assertEqual(content["text_body"], value)
        self.assertEqual(content["subject"], "Welcome " + value)
        self.assertEqual(content["html_body"], markup.replace("{{x}}", escaped))

    def test_html_only_and_source_newlines(self):
        request = job(content={"from": FROM, "html_body": "<b>{{ email }}</b>\r\n"})
        self.assertEqual(render(request)["content"], {"from": FROM, "html_body": "<b>Maya+test@Example.net</b>"})
        request = job("{{ _x1\t}}{{empty}}{{_x1}}\n", substitutions={"_x1": "é\r\n", "empty": ""})
        self.assertEqual(render(request)["content"]["text_body"], "é\r\né\r\n")
        for source, expected in (("x\n", "x"), ("x\r\n", "x"), ("x\n\n", "x\n"), ("", "")):
            self.assertEqual(render(job(source))["content"]["text_body"], expected)

    def test_require_exact_job_shape_and_one_recipient(self):
        self.assertRaises(ValueError, render, None)
        for field in job():
            request = job()
            del request[field]
            self.assertRaises(ValueError, render, request)
        for dialect in (None, "Handlebars", "Static", "jinja", True, {}):
            self.assertRaises(ValueError, render, job(template_dialect=dialect))
        for changes in ({"deferred_spool": True}, {"deferred_spool": 0}, {"deferred_generation": 1},
                        {"metadata": {}}, {"trace_headers": {}}, {"envelope_sender": "{{ email }}"},
                        {"content": "From: a@example.com\n\nHello {{email}}"}, {"content": {"from": FROM}},
                        {"content": {"text_body": "Hello"}}, {"content": []}):
            self.assertRaises(ValueError, render, job(**changes))
        for rows in ([], [TO, TO], TO, [None], [{}], [{"email": "no.dot@here"}], [TO | {"metadata": {}}],
                     [TO | {"name": None}], [TO | {"name": "{{email}}"}], [TO | {"email": "a..b@c.test"}]):
            self.assertRaises(ValueError, render, job(recipients=rows))

    def test_refuse_other_builder_fields_and_templated_addresses(self):
        for extra in ({"headers": {"X-Tag": "{{email}}"}}, {"attachments": []}, {"amp_html_body": "{{email}}"},
                      {"from": {"email": "{{email}}"}}, {"from": FROM | {"name": "{{name}}"}},
                      {"reply_to": FROM | {"name": "{% if x %}"}}, {"reply_to": FROM | {"other": 1}},
                      {"text_body": None}, {"subject": 1}, {"html_body": ["{{ email }}"]}):
            request = job()
            request["content"].update(extra)
            self.assertRaises(ValueError, render, request)

    def test_reject_unsupported_syntax_even_after_valid_tokens(self):
        invalid = ("{{missing}}", "{{}}", "{{", "}}", "{", "}", "{{{email}}}", "{{ email }}}",
                   "{{-email}}", "{{+email}}", "{{email-}}", "{{email\n}}", "{% if email %}", "{# x #}",
                   "{{email|safe}}", "{{'email'}}", "{{1 + 1}}", "{{email.lower()}}", "{{email[0]}}",
                   "{{user.email}}", "{{email or 1}}", "{{email.__class__}}", "{{ range(1) }}",
                   "{% raw %}{{email}}{% endraw %}", "{{ true }}", "{{None}}", "{{ name }}")
        for suffix in invalid:
            for field in ("text_body", "html_body", "subject"):
                with self.subTest(field=field, suffix=suffix):
                    request = job()
                    request["content"][field] = "{{email}}" + suffix
                    original = deepcopy(request)
                    self.assertRaises(ValueError, render, request)
                    self.assertEqual(request, original)

    def test_reject_non_string_invalid_or_unused_substitutions(self):
        for values in (None, [], "", {"x": []}, {"x": None}, {"x": {}}, {"x": False}, {"x": 1},
                       {"x": "{{email}}"}, {"x": "{% if y %}"}, {"x": "\ud800"}, {"x": "\x00"},
                       {"x": "a\rb"}, {"x": "ok", "unused": "v"}, {3: "x"}):
            self.assertRaises(ValueError, render, job("{{x}}", substitutions=values))
            self.assertRaises(ValueError, render, job("{{x}}", recipients=[TO | {"substitutions": values}]))
        for key in ("1x", "x-y", "é", "x.y", "False", "true", "none", "not", "self", "__class__", "x" * 65):
            self.assertRaises(ValueError, render, job("{{" + key + "}}", substitutions={key: "x"}))
        self.assertRaises(ValueError, render, job(substitutions={"email": {}}))

    def test_header_injection_and_invalid_controls(self):
        for bad in ("\r\nBcc: other@example.org", "\n", "\r", "\t", "\x00", "\x7f", "\x85",
                    "\u2028", "\u2029", "\ud800", "=?utf-8?b?DQo=?="):
            request = job(substitutions={"x": bad})
            request["content"]["subject"] = "Hello {{x}}"
            self.assertRaises(ValueError, render, request)
            self.assertRaises(ValueError, render, job(content={"from": FROM, "subject": bad, "text_body": ""}))
        request = job(substitutions={"x": "?utf-8?b?DQo=?="})
        request["content"]["subject"] = "={{x}}"
        self.assertRaises(ValueError, render, request)
        for field in ("name", "email"):
            self.assertRaises(ValueError, render, job(recipients=[TO | {field: "X\r\n Cc: y@example.org"}]))
        for malformed in ("\r", "\x00", "\udfff", "a\rb"):
            self.assertRaises(ValueError, render, job(malformed))

    def test_html_placeholders_in_markup_or_code_are_rejected(self):
        for source in ('<a href="{{email}}">click</a>', '<a title="> {{ email }}">',
                       "<div x={{email}}>", "<{{email}}>", "<!--{{email}}-->", "<style>{{email}}</style>",
                       "<ScRiPt>{{email}}</ScRiPt>", "<svg>{{email}}</svg>", "<p {{email}}",
                       "<a " + " " * 200000 + "{{email}}>"):
            self.assertRaises(ValueError, render, job(content={"from": FROM, "html_body": source}))

    def test_utf8_bounds_and_expansion_limits_are_aggregate(self):
        limit = 256 * 1024
        self.assertEqual(render(job("é" * (limit // 2)))["content"]["text_body"], "é" * (limit // 2))
        self.assertRaises(ValueError, render, job("é" * (limit // 2) + "\n"))
        self.assertRaises(ValueError, render, job("{{" + " " * 240000 + "email"))
        request = job("{{x}}" * 64, substitutions={"x": "é" * 2048})
        self.assertEqual(len(render(request)["content"]["text_body"].encode()), limit)
        request["content"]["html_body"] = "!"
        self.assertRaises(ValueError, render, request)
        self.assertRaises(ValueError, render, job("{{x}}", substitutions={"x": "é" * 2049}))
        self.assertRaises(ValueError, render, job(substitutions={"x": "/" * 4096},
                                                 content={"from": FROM, "html_body": "{{x}}" * 11}))
        request = job("{{x}}" * 1024, substitutions={"x": ""})
        self.assertEqual(render(request)["content"]["text_body"], "")
        request["content"]["subject"] = "{{x}}"
        self.assertRaises(ValueError, render, request)
        request = job(substitutions={"x": "é" * 494})
        request["content"]["subject"] = "a{{x}}"
        self.assertEqual(len(render(request)["content"]["subject"].encode()), 989)
        request["content"]["subject"] += "a"
        self.assertRaises(ValueError, render, request)

    def test_map_limits(self):
        def filled(count, size):
            values = {f"x{i}": "a" * size for i in range(count)}
            return job("".join("{{" + key + "}}" for key in values), substitutions=values)

        self.assertEqual(len(render(filled(64, 1024))["content"]["text_body"]), 65536)
        self.assertRaises(ValueError, render, filled(65, 1))
        self.assertRaises(ValueError, render, filled(64, 1025))


if __name__ == "__main__":
    unittest.main()
