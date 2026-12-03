package io.github.amayur.openfhe.examples;

import io.github.amayur.openfhe.*;
import java.nio.file.Path;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

// port of openfhe-python examples/pke/simple-integers-serial-bgvrns.py
public class SimpleIntegersSerialBgvrnsTest {
    @TempDir Path tmp;

    @ParameterizedTest
    @EnumSource(SerType.class)
    public void simpleIntegersSerialBgvrns(SerType serType) throws Exception {
        // Sample Program: Step 1: Set CryptoContext
        CCParamsBGVRNS parameters = new CCParamsBGVRNS();
        parameters.SetPlaintextModulus(65537);
        parameters.SetMultiplicativeDepth(2);
        SimpleIntegersSerialTest.mainAction(OpenFHE.GenCryptoContext(parameters), SimpleIntegersSerialTest.datafolder(tmp), serType);
    }
}
