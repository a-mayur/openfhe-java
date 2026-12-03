package io.github.amayur.openfhe.examples;

import static io.github.amayur.openfhe.OpenFHE.*;
import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

// port of openfhe-python examples/binfhe/boolean-ap.py
public class BooleanApTest {
    @Test
    public void booleanAp() {
        // The second argument is the bootstrapping method (AP or GINX). The default method is GINX.
        // Here we explicitly set AP. GINX typically provides better performance: the bootstrapping
        // key is much smaller in GINX (by 20x) while the runtime is roughly the same.
        assertEquals(1, BooleanTest.run(STD128, AP));
    }
}
