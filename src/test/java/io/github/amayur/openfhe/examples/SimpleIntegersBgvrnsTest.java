package io.github.amayur.openfhe.examples;

import static io.github.amayur.openfhe.OpenFHE.*;

import io.github.amayur.openfhe.*;
import org.junit.jupiter.api.Test;

// port of openfhe-python examples/pke/simple-integers-bgvrns.py
public class SimpleIntegersBgvrnsTest {
    @Test
    public void simpleIntegersBgvrns() {
        // Sample Program: Step 1: Set CryptoContext
        CCParamsBGVRNS parameters = new CCParamsBGVRNS();
        parameters.SetPlaintextModulus(65537);
        parameters.SetMultiplicativeDepth(2);
        // Steps 2-5 are the same as in simple-integers
        SimpleIntegersTest.run(GenCryptoContext(parameters));
    }
}
