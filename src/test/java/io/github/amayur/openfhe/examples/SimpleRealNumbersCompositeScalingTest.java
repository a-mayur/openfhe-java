package io.github.amayur.openfhe.examples;

import static io.github.amayur.openfhe.OpenFHE.*;
import static io.github.amayur.openfhe.examples.SimpleRealNumbersTest.assertClose;

import io.github.amayur.openfhe.*;
import org.junit.jupiter.api.Test;

// port of openfhe-python examples/pke/simple-real-numbers-composite-scaling.py
// the python script reads [firstModSize] [scalingModSize] [registerWordSize] [multDepth] from argv;
// here they come from the system properties of the same names
public class SimpleRealNumbersCompositeScalingTest {
    @Test
    public void simpleRealNumbersCompositeScaling() {
        int multDepth = Integer.getInteger("multDepth", 2);
        int firstModSize = Integer.getInteger("firstModSize", 90);
        int scaleModSize = Integer.getInteger("scalingModSize", 73);
        int batchSize = 8;
        int registerWordSize = Integer.getInteger("registerWordSize", 32);

        System.out.println("First Mod Size: " + firstModSize);
        System.out.println("Scaling Mod Size: " + scaleModSize);
        System.out.println("Register Word Size: " + registerWordSize);
        System.out.println("Multiplicative Depth: " + multDepth);

        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        parameters.SetMultiplicativeDepth(multDepth);
        parameters.SetFirstModSize(firstModSize);
        parameters.SetScalingModSize(scaleModSize);
        parameters.SetBatchSize(batchSize);
        parameters.SetSecurityLevel(SecurityLevel.HEStd_NotSet);
        parameters.SetRingDim(1 << 12);
        parameters.SetScalingTechnique(ScalingTechnique.COMPOSITESCALINGAUTO);
        parameters.SetRegisterWordSize(registerWordSize);

        CryptoContext cc = GenCryptoContext(parameters);
        cc.Enable(PKE);
        cc.Enable(KEYSWITCH);
        cc.Enable(LEVELEDSHE);
        System.out.println("CKKS scheme is using ring dimension " + cc.GetRingDimension() + "\n");

        KeyPair keys = cc.KeyGen();
        cc.EvalMultKeyGen(keys.secretKey());
        cc.EvalRotateKeyGen(keys.secretKey(), new int[] {1, -2});

        double[] x1 = {0.25, 0.5, 0.75, 1.0, 2.0, 3.0, 4.0, 5.0};
        double[] x2 = {5.0, 4.0, 3.0, 2.0, 1.0, 0.75, 0.5, 0.25};
        Plaintext ptxt1 = cc.MakeCKKSPackedPlaintext(x1);
        Plaintext ptxt2 = cc.MakeCKKSPackedPlaintext(x2);
        System.out.println("Input x1: " + ptxt1);
        System.out.println("Input x2: " + ptxt2);

        Ciphertext c1 = cc.Encrypt(keys.publicKey(), ptxt1);
        Ciphertext c2 = cc.Encrypt(keys.publicKey(), ptxt2);

        Ciphertext cAdd = cc.EvalAdd(c1, c2);
        Ciphertext cSub = cc.EvalSub(c1, c2);
        Ciphertext cScalar = cc.EvalMult(c1, 4.0);
        Ciphertext cMul = cc.EvalMult(c1, c2);
        Ciphertext cRot1 = cc.EvalRotate(c1, 1);
        Ciphertext cRot2 = cc.EvalRotate(c1, -2);

        System.out.println("\nResults of homomorphic computations:\n");
        Plaintext result = cc.Decrypt(keys.secretKey(), c1);
        result.SetLength(batchSize);
        System.out.print("x1 = " + result);
        System.out.println("Estimated precision in bits: " + result.GetLogPrecision());
        assertClose(x1, result.GetRealPackedValue(), 1e-6);

        result = cc.Decrypt(keys.secretKey(), cAdd);
        result.SetLength(batchSize);
        System.out.print("x1 + x2 = " + result);
        System.out.println("Estimated precision in bits: " + result.GetLogPrecision());
        assertClose(new double[] {5.25, 4.5, 3.75, 3, 3, 3.75, 4.5, 5.25}, result.GetRealPackedValue(), 1e-6);

        result = cc.Decrypt(keys.secretKey(), cSub);
        result.SetLength(batchSize);
        System.out.println("x1 - x2 = " + result);
        assertClose(new double[] {-4.75, -3.5, -2.25, -1, 1, 2.25, 3.5, 4.75}, result.GetRealPackedValue(), 1e-6);

        result = cc.Decrypt(keys.secretKey(), cScalar);
        result.SetLength(batchSize);
        System.out.println("4 * x1 = " + result);
        assertClose(new double[] {1, 2, 3, 4, 8, 12, 16, 20}, result.GetRealPackedValue(), 1e-6);

        result = cc.Decrypt(keys.secretKey(), cMul);
        result.SetLength(batchSize);
        System.out.println("x1 * x2 = " + result);
        assertClose(new double[] {1.25, 2, 2.25, 2, 2, 2.25, 2, 1.25}, result.GetRealPackedValue(), 1e-6);

        result = cc.Decrypt(keys.secretKey(), cRot1);
        result.SetLength(batchSize);
        System.out.println("\nIn rotations, very small outputs (~10^-10 here) correspond to 0's:");
        System.out.println("x1 rotate by 1 = " + result);
        assertClose(new double[] {0.5, 0.75, 1, 2, 3, 4, 5, 0.25}, result.GetRealPackedValue(), 1e-6);

        result = cc.Decrypt(keys.secretKey(), cRot2);
        result.SetLength(batchSize);
        System.out.println("x1 rotate by -2 = " + result);
        assertClose(new double[] {4, 5, 0.25, 0.5, 0.75, 1, 2, 3}, result.GetRealPackedValue(), 1e-6);

        Ciphertext cSubDouble = cc.EvalSub(c1, 0.5);
        System.out.println("c1 noise degree = " + c1.GetNoiseScaleDeg());
        System.out.println("c1 scaling factor = " + c1.GetScalingFactor());
        Ciphertext cAddNegDouble = cc.EvalAdd(c1, -0.5);
        result = cc.Decrypt(keys.secretKey(), cSubDouble);
        result.SetLength(batchSize);
        System.out.println("x1 - 0.5 = " + result);
        result = cc.Decrypt(keys.secretKey(), cAddNegDouble);
        result.SetLength(batchSize);
        System.out.println("x1 + (-0.5) = " + result);
        assertClose(new double[] {-0.25, 0, 0.25, 0.5, 1.5, 2.5, 3.5, 4.5}, result.GetRealPackedValue(), 1e-6);
    }
}
