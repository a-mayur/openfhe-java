package io.github.amayur.openfhe.examples;

import static io.github.amayur.openfhe.OpenFHE.*;
import static org.junit.jupiter.api.Assertions.assertEquals;

import io.github.amayur.openfhe.*;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

// port of openfhe-python examples/pke/simple-complex-numbers.py
public class SimpleComplexNumbersTest {
    static Complex c(double re, double im) {
        return new Complex(re, im);
    }

    static void assertComplexClose(Complex[] expected, Complex[] actual, double tol) {
        for (int i = 0; i < expected.length; i++) {
            assertEquals(expected[i].real(), actual[i].real(), tol, "slot " + i + " real");
            assertEquals(expected[i].imag(), actual[i].imag(), tol, "slot " + i + " imag");
        }
    }

    static Complex[] map(Complex[] x, java.util.function.UnaryOperator<double[]> f) {
        Complex[] r = new Complex[x.length];
        for (int i = 0; i < x.length; i++) {
            double[] v = f.apply(new double[] {x[i].real(), x[i].imag()});
            r[i] = c(v[0], v[1]);
        }
        return r;
    }

    @Test
    public void simpleComplexNumbers() {
        System.out.println("\n================= Simple Operations on Complex Numbers =====================");
        int multDepth = 1;
        int scaleModSize = 50;
        int batchSize = 8;

        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        parameters.SetMultiplicativeDepth(multDepth);
        parameters.SetScalingModSize(scaleModSize);
        parameters.SetBatchSize(batchSize);
        parameters.SetCKKSDataType(CKKSDataType.COMPLEX);

        CryptoContext cc = GenCryptoContext(parameters);
        cc.Enable(PKE);
        cc.Enable(KEYSWITCH);
        cc.Enable(LEVELEDSHE);
        System.out.println("CKKS scheme is using ring dimension " + cc.GetRingDimension() + "\n");

        KeyPair keys = cc.KeyGen();
        cc.EvalMultKeyGen(keys.secretKey());
        cc.EvalRotateKeyGen(keys.secretKey(), new int[] {1, -2});
        // the automorphism index 2N-1 is complex conjugation
        int indexConj = 2 * cc.GetRingDimension() - 1;
        cc.EvalAutomorphismKeyGen(keys.secretKey(), new int[] {indexConj});

        Complex[] x1 = {c(0.25, 0.25), c(0.5, 0.5), c(0.75, 0.75), c(1.0, 1.0),
                c(2.0, 2.0), c(3.0, 3.0), c(4.0, 4.0), c(5.0, 5.0)};
        Complex[] x2 = {c(5.0, -5.0), c(4.0, -4.0), c(3.0, -3.0), c(2.0, -2.0),
                c(1.0, -1.0), c(0.75, -0.75), c(0.5, -0.5), c(0.25, -0.25)};
        Complex constComplex = c(1.0, -2.0);
        Complex constComplex2 = c(1.0, 0.5);

        Plaintext ptxt1 = cc.MakeCKKSPackedPlaintext(x1);
        Plaintext ptxt2 = cc.MakeCKKSPackedPlaintext(x2);
        System.out.print("Input x1: " + ptxt1);
        System.out.print("Input x2: " + ptxt2);

        Ciphertext c1 = cc.Encrypt(keys.publicKey(), ptxt1);
        Ciphertext c2 = cc.Encrypt(keys.publicKey(), ptxt2);

        Ciphertext cAdd = cc.EvalAdd(c1, c2);
        Ciphertext cSub = cc.EvalSub(c1, c2);
        Ciphertext cScalar = cc.EvalMult(c1, 4.0);
        Ciphertext cMul = cc.EvalMult(c1, c2);
        Ciphertext cRot1 = cc.EvalRotate(c1, 1);
        Ciphertext cRot2 = cc.EvalRotate(c1, -2);
        EvalKeyMap evalConjKeyMap = CryptoContext.GetEvalAutomorphismKeyMap(c1.GetKeyTag());
        Ciphertext cConj1 = cc.EvalAutomorphism(c1, indexConj, evalConjKeyMap);
        Ciphertext cMulC = cc.EvalMult(c1, constComplex);
        Ciphertext cAddC = cc.EvalAdd(c2, constComplex);
        cc.EvalAddInPlace(cAddC, constComplex2);
        Ciphertext cSubC = cc.EvalSub(c2, constComplex);
        cc.EvalSubInPlace(cSubC, constComplex2);

        System.out.println("\nDecrypted complex inputs:\n");
        Plaintext result = cc.Decrypt(keys.secretKey(), c1);
        result.SetLength(batchSize);
        System.out.print("x1 = " + result);
        assertComplexClose(x1, result.GetCKKSPackedValue(), 1e-6);
        result = cc.Decrypt(keys.secretKey(), c2);
        result.SetLength(batchSize);
        System.out.print("x2 = " + result);
        assertComplexClose(x2, result.GetCKKSPackedValue(), 1e-6);

        System.out.println("\nResults of homomorphic computations:\n");
        Complex[] sum = new Complex[batchSize], diff = new Complex[batchSize], prod = new Complex[batchSize];
        for (int i = 0; i < batchSize; i++) {
            double a = x1[i].real(), b = x1[i].imag(), cr = x2[i].real(), ci = x2[i].imag();
            sum[i] = c(a + cr, b + ci);
            diff[i] = c(a - cr, b - ci);
            prod[i] = c(a * cr - b * ci, a * ci + b * cr);
        }

        result = cc.Decrypt(keys.secretKey(), cAdd);
        result.SetLength(batchSize);
        System.out.print("x1 + x2 = " + result);
        assertComplexClose(sum, result.GetCKKSPackedValue(), 1e-6);

        result = cc.Decrypt(keys.secretKey(), cSub);
        result.SetLength(batchSize);
        System.out.print("x1 - x2 = " + result);
        assertComplexClose(diff, result.GetCKKSPackedValue(), 1e-6);

        result = cc.Decrypt(keys.secretKey(), cScalar);
        result.SetLength(batchSize);
        System.out.print("4 * x1 = " + result);
        assertComplexClose(map(x1, v -> new double[] {4 * v[0], 4 * v[1]}), result.GetCKKSPackedValue(), 1e-6);

        result = cc.Decrypt(keys.secretKey(), cMul);
        result.SetLength(batchSize);
        System.out.print("x1 * x2 = " + result);
        assertComplexClose(prod, result.GetCKKSPackedValue(), 1e-5);

        result = cc.Decrypt(keys.secretKey(), cRot1);
        result.SetLength(batchSize);
        System.out.println("\nIn rotations, very small outputs (~10^-10 here) correspond to 0's:");
        System.out.print("x1 rotated by 1 = " + result);
        Complex[] rot1 = new Complex[batchSize], rot2 = new Complex[batchSize];
        for (int i = 0; i < batchSize; i++) {
            rot1[i] = x1[(i + 1) % batchSize];
            rot2[i] = x1[(i - 2 + batchSize) % batchSize];
        }
        assertComplexClose(rot1, result.GetCKKSPackedValue(), 1e-6);

        result = cc.Decrypt(keys.secretKey(), cRot2);
        result.SetLength(batchSize);
        System.out.print("x1 rotated by -2 = " + result);
        assertComplexClose(rot2, result.GetCKKSPackedValue(), 1e-6);

        result = cc.Decrypt(keys.secretKey(), cConj1);
        result.SetLength(batchSize);
        System.out.print("x1 conjugated = " + result);
        assertComplexClose(map(x1, v -> new double[] {v[0], -v[1]}), result.GetCKKSPackedValue(), 1e-6);

        result = cc.Decrypt(keys.secretKey(), cMulC);
        result.SetLength(batchSize);
        System.out.print("x1 * (1 - 2i) = " + result);
        assertComplexClose(map(x1, v -> new double[] {v[0] + 2 * v[1], v[1] - 2 * v[0]}), result.GetCKKSPackedValue(), 1e-6);

        result = cc.Decrypt(keys.secretKey(), cAddC);
        result.SetLength(batchSize);
        System.out.print("x2 + (1 - 2i) + (1 + 0.5i) = " + result);
        assertComplexClose(map(x2, v -> new double[] {v[0] + 2, v[1] - 1.5}), result.GetCKKSPackedValue(), 1e-6);

        result = cc.Decrypt(keys.secretKey(), cSubC);
        result.SetLength(batchSize);
        System.out.print("x2 - (1 - 2i) - (1 + 0.5i) = " + result);
        assertComplexClose(map(x2, v -> new double[] {v[0] - 2, v[1] + 1.5}), result.GetCKKSPackedValue(), 1e-6);
    }

    static Complex[] bootstrapInput(int numSlots) {
        Complex[] x = {c(0.25, 0.25), c(0.5, -0.5), c(0.75, 0.75), c(1.0, -1.0),
                c(2.0, 2.0), c(3.0, -3.0), c(4.0, 4.0), c(5.0, -5.0)};
        Complex[] filled = new Complex[numSlots];
        for (int i = 0; i < numSlots; i++) filled[i] = i < x.length ? x[i] : c(0, 0);
        return filled;
    }

    static CCParamsCKKSRNS bootstrapParameters(SecretKeyDist secretKeyDist, int ringDim) {
        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        parameters.SetSecretKeyDist(secretKeyDist);
        parameters.SetSecurityLevel(SecurityLevel.HEStd_NotSet);
        parameters.SetRingDim(ringDim);
        parameters.SetScalingModSize(59);
        parameters.SetScalingTechnique(ScalingTechnique.FLEXIBLEAUTO);
        parameters.SetFirstModSize(60);
        parameters.SetCKKSDataType(CKKSDataType.COMPLEX);
        return parameters;
    }

    static CryptoContext fheContext(CCParamsCKKSRNS parameters) {
        CryptoContext cryptoContext = GenCryptoContext(parameters);
        cryptoContext.Enable(PKE);
        cryptoContext.Enable(KEYSWITCH);
        cryptoContext.Enable(LEVELEDSHE);
        cryptoContext.Enable(ADVANCEDSHE);
        cryptoContext.Enable(FHE);
        return cryptoContext;
    }

    @Test
    public void simpleBootstrappingComplex() {
        System.out.println("\n================= Bootstrapping Complex Numbers =====================");
        SecretKeyDist secretKeyDist = SecretKeyDist.UNIFORM_TERNARY;
        int ringDim = 1 << 6;
        CCParamsCKKSRNS parameters = bootstrapParameters(secretKeyDist, ringDim);
        int numSlots = ringDim / 2;
        int[] levelBudget = {2, 2};
        int levelsAvailableAfterBootstrap = 10;
        int depth = levelsAvailableAfterBootstrap + FHECKKSRNS.GetBootstrapDepth(levelBudget, secretKeyDist);
        parameters.SetMultiplicativeDepth(depth);
        CryptoContext cryptoContext = fheContext(parameters);
        System.out.println("CKKS scheme is using ring dimension " + ringDim + " and number of slots " + numSlots + "\n");

        cryptoContext.EvalBootstrapSetup(levelBudget, new int[] {0, 0}, numSlots);
        KeyPair keyPair = cryptoContext.KeyGen();
        cryptoContext.EvalMultKeyGen(keyPair.secretKey());
        cryptoContext.EvalBootstrapKeyGen(keyPair.secretKey(), numSlots);

        Complex[] x = bootstrapInput(numSlots);
        int encodedLength = x.length;
        Plaintext ptxt = cryptoContext.MakeCKKSPackedPlaintext(x, 1, depth - 1, null, numSlots);
        ptxt.SetLength(encodedLength);
        System.out.println("Input: " + ptxt);

        Ciphertext ciph = cryptoContext.Encrypt(keyPair.publicKey(), ptxt);
        System.out.println("Initial number of levels remaining: " + (depth - ciph.GetLevel()));
        Ciphertext ciphertextAfter = cryptoContext.EvalBootstrap(ciph);
        long levelsAfter = depth - ciphertextAfter.GetLevel() - (ciphertextAfter.GetNoiseScaleDeg() - 1);
        System.out.println("Number of levels remaining after bootstrapping: " + levelsAfter + "\n");
        assertEquals(levelsAvailableAfterBootstrap, levelsAfter);

        Plaintext result = cryptoContext.Decrypt(keyPair.secretKey(), ciphertextAfter);
        result.SetLength(encodedLength);
        System.out.print("Output after bootstrapping:\n\t" + result);
        assertComplexClose(x, result.GetCKKSPackedValue(), 1e-2);
    }

    @Test
    public void simpleBootstrappingStCFirstComplex() {
        System.out.println("\n================= Bootstrapping Complex Numbers with StC Transformation First =====================");
        SecretKeyDist secretKeyDist = SecretKeyDist.UNIFORM_TERNARY;
        int ringDim = 1 << 6;
        CCParamsCKKSRNS parameters = bootstrapParameters(secretKeyDist, ringDim);
        int numSlots = ringDim / 2;
        int[] levelBudget = {2, 2};
        int levelsAvailableAfterBootstrap = 10 + levelBudget[1];
        int depth = levelsAvailableAfterBootstrap + FHECKKSRNS.GetBootstrapDepth(new int[] {levelBudget[0], 0}, secretKeyDist);
        parameters.SetMultiplicativeDepth(depth);
        CryptoContext cryptoContext = fheContext(parameters);
        System.out.println("CKKS scheme is using ring dimension " + ringDim + " and number of slots " + numSlots + " with depth " + depth + "\n");

        cryptoContext.EvalBootstrapSetup(levelBudget, new int[] {0, 0}, numSlots, 0, true, true);
        KeyPair keyPair = cryptoContext.KeyGen();
        cryptoContext.EvalMultKeyGen(keyPair.secretKey());
        cryptoContext.EvalBootstrapKeyGen(keyPair.secretKey(), numSlots);

        Complex[] x = bootstrapInput(numSlots);
        int encodedLength = x.length;
        Plaintext ptxt = cryptoContext.MakeCKKSPackedPlaintext(x, 1, depth - 1 - levelBudget[1], null, numSlots);
        ptxt.SetLength(encodedLength);
        System.out.println("Input: " + ptxt);

        Ciphertext ciph = cryptoContext.Encrypt(keyPair.publicKey(), ptxt);
        System.out.println("Initial number of levels remaining: " + (depth - ciph.GetLevel()));
        Ciphertext ciphertextAfter = cryptoContext.EvalBootstrap(ciph);
        long levelsAfter = depth - ciphertextAfter.GetLevel() - (ciphertextAfter.GetNoiseScaleDeg() - 1);
        System.out.println("Number of levels remaining after bootstrapping: " + levelsAfter + "\n");

        Plaintext result = cryptoContext.Decrypt(keyPair.secretKey(), ciphertextAfter);
        result.SetLength(2 * encodedLength);
        System.out.print("Output after bootstrapping:\n\t" + result);
        assertComplexClose(x, Arrays.copyOf(result.GetCKKSPackedValue(), encodedLength), 1e-2);
    }
}
