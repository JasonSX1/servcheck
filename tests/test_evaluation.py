import pytest

from servcheck.evaluation import evaluate
from servcheck.models import Audit, Check


def test_metrics_show_missing_data_instead_of_healthy(tmp_path):
    reference = tmp_path / "reference.csv"
    reference.write_text("check_id,expected\na,finding\nb,ok\nc,finding\nd,ok\ne,finding\n")
    data = Audit(
        "test",
        "test",
        {},
        [
            Check("a", "finding", "a"),
            Check("b", "finding", "b"),
            Check("c", "ok", "c"),
            Check("d", "ok", "d"),
        ],
    )
    result = evaluate(reference, data)
    assert (result["tp"], result["fp"], result["tn"], result["fn"]) == (1, 1, 1, 1)
    assert result["precision"] == result["recall"] == 0.5
    assert result["coverage"] == 0.8 and result["unclassified"][0]["check_id"] == "e"


def test_undefined_denominator_is_not_perfection(tmp_path):
    path = tmp_path / "ref.csv"
    path.write_text("check_id,expected\na,ok\n")
    result = evaluate(path, Audit("a", "b", {}, [Check("a", "ok", "a")]))
    assert result["precision"] is None and result["recall"] is None
    path.write_text("check_id,expected\na,ok\na,finding\n")
    with pytest.raises(ValueError):
        evaluate(path, Audit("a", "b", {}))
