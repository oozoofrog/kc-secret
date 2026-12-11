#include <metal_stdlib>
using namespace metal;

struct ViewportUniforms {
    float2 scale;
    float2 offset;
};

struct VertexOut {
    float4 position [[position]];
    float2 texCoord;
};

vertex VertexOut vncQuadVertex(
    uint vertexID [[vertex_id]],
    constant ViewportUniforms &uniforms [[buffer(0)]]
) {
    constexpr float2 positions[4] = {
        float2(-1.0,  1.0), // Top-Left
        float2(-1.0, -1.0), // Bottom-Left
        float2( 1.0,  1.0), // Top-Right
        float2( 1.0, -1.0), // Bottom-Right
    };

    constexpr float2 texCoords[4] = {
        float2(0.0, 0.0),
        float2(0.0, 1.0),
        float2(1.0, 0.0),
        float2(1.0, 1.0),
    };

    VertexOut out;
    float2 transformed = positions[vertexID] * uniforms.scale + uniforms.offset;
    out.position = float4(transformed, 0.0, 1.0);
    out.texCoord = texCoords[vertexID];
    return out;
}

fragment half4 vncQuadFragment(
    VertexOut in [[stage_in]],
    texture2d<half> framebufferTexture [[texture(0)]]
) {
    constexpr sampler linearSampler(
        mag_filter::linear,
        min_filter::linear,
        address::clamp_to_edge
    );
    return framebufferTexture.sample(linearSampler, in.texCoord);
}
