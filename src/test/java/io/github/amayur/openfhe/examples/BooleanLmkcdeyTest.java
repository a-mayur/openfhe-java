package io.github.amayur.openfhe.examples;

import static io.github.amayur.openfhe.OpenFHE.*;
import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

// port of openfhe-python examples/binfhe/boolean-lmkcdey.py
public class BooleanLmkcdeyTest {
    @Test
    public void booleanLmkcdey() {
        // We use the STD128 setting optimized for the LMKCDEY mode.
        assertEquals(1, BooleanTest.run(STD128, LMKCDEY));
    }
}
