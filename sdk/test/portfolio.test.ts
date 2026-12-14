import { expect, test } from "vitest";
import { numerics } from "@kontor/sdk";

test("storage collateral vectors use one rounded multiplier on the distinct base sum", () => {
  const {
    stringToDecimal: decimal,
    decimalToString: show,
    addDecimal: add,
    mulDecimal: mul,
    divDecimal: div,
    log10Decimal: log,
  } = numerics;
  function floor(base: string, active: bigint) {
    // n + 2 can overflow u64. Match the contract by adding in Decimal.
    const count = decimal((active || 1n).toString());
    const ln = mul(
      log(add(count, decimal("2"))),
      decimal("2.302585092994045684"),
    );
    return show(mul(decimal(base), add(decimal("1"), div(decimal("30"), ln))));
  }
  expect(floor("0", 0n)).toBe("0");
  expect(floor("10", 0n)).toBe(floor("10", 1n));
  expect(floor("11", 1n)).toBe("311.378944786856339998");
  expect(floor("11", 2n)).toBe("249.044681746678962353");
  expect(floor("10", 1n)).toBe("283.07176798805121818");
  expect(floor("44", 2n)).toBe("996.178726986715849412");
  expect(floor("1000000000", 1024n)).toBe("5326867102.824480262");
  expect(floor("1000000000", 2n ** 64n - 1n)).toBe("1676263300.416701597");
});
