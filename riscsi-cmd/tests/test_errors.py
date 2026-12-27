import unittest

from riscsi_cmd import AlreadyExists
from riscsi_cmd import Busy
from riscsi_cmd import ConfigError
from riscsi_cmd import ControlError
from riscsi_cmd import Error
from riscsi_cmd import NotFound
from riscsi_cmd import OutputError
from riscsi_cmd import Refused
from riscsi_cmd import Response
from riscsi_cmd import ResponseError
from riscsi_cmd.errors import refusal


class ErrorsTest(unittest.TestCase):
    def test_display_no_config_paths(self):
        self.assertEqual(
            str(ConfigError("no config paths provided")),
            "config: no config paths provided",
        )

    def test_display_control_and_output(self):
        self.assertEqual(str(ControlError("closed")), "control: closed")
        self.assertEqual(str(OutputError("toml: x")), "output: toml: x")

    def test_display_refused_names_the_code_and_message(self):
        response = Response(
            "r",
            error=ResponseError("not_found", "no such LUN"),
        )
        self.assertEqual(str(Refused(response)), "not_found: no such LUN")

    def test_every_error_is_an_error(self):
        response = Response("r", error=ResponseError("c", "m"))
        for error in (
            ConfigError("x"),
            ControlError("x"),
            OutputError("x"),
            Refused(response),
        ):
            self.assertIsInstance(error, Error)

    def test_refused_needs_an_error_response(self):
        with self.assertRaises(ValueError):
            Refused(Response("r", {}))

    def test_refusal_of_an_existing_resource_is_already_exists(self):
        response = Response(
            "r",
            error=ResponseError("already_exists", "portal already exists"),
        )
        error = refusal(response)
        self.assertIsInstance(error, AlreadyExists)
        self.assertIsInstance(error, Refused)
        self.assertEqual(error.code, "already_exists")
        self.assertEqual(str(error), "already_exists: portal already exists")

    def test_refusal_picks_the_class_of_its_code(self):
        for [code, kind] in (
            ("already_exists", AlreadyExists),
            ("not_found", NotFound),
            ("busy", Busy),
        ):
            with self.subTest(code=code):
                response = Response("r", error=ResponseError(code, "m"))
                error = refusal(response)
                self.assertIs(type(error), kind)
                self.assertIsInstance(error, Refused)
                self.assertEqual(error.code, code)

    def test_refusal_of_another_code_is_a_plain_refused(self):
        response = Response("r", error=ResponseError("invalid_params", "m"))
        error = refusal(response)
        self.assertIs(type(error), Refused)

    def test_refusal_needs_an_error_response(self):
        with self.assertRaises(ValueError):
            refusal(Response("r", {}))


if __name__ == "__main__":
    unittest.main()
