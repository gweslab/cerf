from __future__ import annotations

from pathlib import Path

from rust_source_patch import NewFile, SourceEdit, SourcePatch

GRID_PARAM = "    grid: Option<crate::pixel_grid::PixelGrid>,\n"

RENDER_SIGNATURE = (
    "    tree: &usvg::Tree,\n"
    "    transform: tiny_skia::Transform,\n"
    "    pixmap: &mut tiny_skia::PixmapMut,\n"
)

C_RENDER_PARAMS = (
    "    tree: *const resvg_render_tree,\n"
    "    transform: resvg_transform,\n"
    "    width: u32,\n"
    "    height: u32,\n"
    "    pixmap: *mut c_char,\n"
)

PIXMAP_FROM_RAW = (
    "    let pixmap_len = width as usize * height as usize * tiny_skia::BYTES_PER_PIXEL;\n"
    "    let pixmap: &mut [u8] =\n"
    "        unsafe { std::slice::from_raw_parts_mut(pixmap as *mut u8, pixmap_len) };\n"
)

PATCH = SourcePatch(
    Path(__file__).resolve().parent / "resvg_patch",
    (NewFile("pixel_grid.rs", "crates/resvg/src/pixel_grid.rs"),),
    (
        SourceEdit("crates/resvg/src/lib.rs", "mod path;\nmod render;\n", "mod path;\nmod pixel_grid;\nmod render;\n"),
        SourceEdit(
            "crates/resvg/src/lib.rs",
            "    let max_bbox = max_filter_bbox(pixmap.width(), pixmap.height());\n\n"
            "    let ctx = render::Context { max_bbox };\n"
            "    render::render_nodes(tree.root(), &ctx, transform, pixmap);\n}\n",
            "    render_on_grid(tree, None, transform, pixmap);\n}\n\n"
            "#[allow(missing_docs)]\n"
            "pub fn render_on_pixel_grid(\n" + RENDER_SIGNATURE + ") {\n"
            "    render_on_grid(tree, pixel_grid::PixelGrid::from_root(transform), transform, pixmap);\n}\n\n"
            "fn render_on_grid(\n"
            "    tree: &usvg::Tree,\n"
            "    grid: Option<pixel_grid::PixelGrid>,\n"
            "    transform: tiny_skia::Transform,\n"
            "    pixmap: &mut tiny_skia::PixmapMut,\n"
            ") {\n"
            "    let max_bbox = max_filter_bbox(pixmap.width(), pixmap.height());\n\n"
            "    let ctx = render::Context { max_bbox, grid };\n"
            "    render::render_nodes(tree.root(), &ctx, transform, pixmap);\n}\n",
        ),
        SourceEdit(
            "crates/resvg/src/lib.rs",
            "    let ctx = render::Context { max_bbox };\n    render::render_node(node, &ctx, transform, pixmap);\n",
            "    let ctx = render::Context { max_bbox, grid: None };\n    render::render_node(node, &ctx, transform, pixmap);\n",
        ),
        SourceEdit(
            "crates/resvg/src/render.rs",
            "pub struct Context {\n    pub max_bbox: tiny_skia::IntRect,\n}\n",
            "pub struct Context {\n    pub max_bbox: tiny_skia::IntRect,\n    pub grid: Option<crate::pixel_grid::PixelGrid>,\n}\n",
        ),
        SourceEdit(
            "crates/resvg/src/render.rs",
            "    render_nodes(group, ctx, transform, &mut sub_pixmap.as_mut());\n",
            "    let sub_ctx = Context {\n"
            "        max_bbox: ctx.max_bbox,\n"
            "        grid: ctx.grid.map(|grid| grid.shifted(-ibbox.x(), -ibbox.y())),\n"
            "    };\n\n"
            "    render_nodes(group, &sub_ctx, transform, &mut sub_pixmap.as_mut());\n",
        ),
        SourceEdit(
            "crates/resvg/src/render.rs",
            "        crate::clip::apply(clip_path, transform, &mut sub_pixmap);\n",
            "        crate::clip::apply(clip_path, sub_ctx.grid, transform, &mut sub_pixmap);\n",
        ),
        SourceEdit(
            "crates/resvg/src/render.rs",
            "        crate::mask::apply(mask, ctx, transform, &mut sub_pixmap);\n",
            "        crate::mask::apply(mask, &sub_ctx, transform, &mut sub_pixmap);\n",
        ),
        SourceEdit(
            "crates/resvg/src/path.rs",
            "    pixmap.fill_path(path.data(), &paint, rule, transform, None);\n",
            "    crate::pixel_grid::fill_path(ctx.grid, pixmap, path.data(), &paint, rule, transform);\n",
        ),
        SourceEdit(
            "crates/resvg/src/path.rs",
            "    pixmap.stroke_path(path.data(), &paint, &stroke.to_tiny_skia(), transform, None);\n",
            "    crate::pixel_grid::stroke_path(ctx.grid, pixmap, path.data(), &paint, stroke, transform);\n",
        ),
        SourceEdit(
            "crates/resvg/src/path.rs",
            "    crate::render::render_nodes(pattern.root(), ctx, transform, &mut pixmap.as_mut());\n",
            "    let pattern_ctx = crate::render::Context {\n"
            "        max_bbox: ctx.max_bbox,\n"
            "        grid: None,\n"
            "    };\n"
            "    crate::render::render_nodes(pattern.root(), &pattern_ctx, transform, &mut pixmap.as_mut());\n",
        ),
        SourceEdit(
            "crates/resvg/src/mask.rs",
            "        alpha_mask.fill_path(\n"
            "            &tiny_skia::PathBuilder::from_rect(mask.rect().to_rect()),\n",
            "        crate::pixel_grid::fill_mask(\n"
            "            ctx.grid,\n"
            "            &mut alpha_mask,\n"
            "            &tiny_skia::PathBuilder::from_rect(mask.rect().to_rect()),\n",
        ),
        SourceEdit(
            "crates/resvg/src/filter/mod.rs",
            "        max_bbox: tiny_skia::IntRect::from_xywh(0, 0, region.width(), region.height()).unwrap(),\n    };\n",
            "        max_bbox: tiny_skia::IntRect::from_xywh(0, 0, region.width(), region.height()).unwrap(),\n"
            "        grid: None,\n    };\n",
        ),
        SourceEdit(
            "crates/resvg/src/clip.rs",
            "pub fn apply(\n    clip: &usvg::ClipPath,\n",
            "pub fn apply(\n    clip: &usvg::ClipPath,\n" + GRID_PARAM,
        ),
        SourceEdit(
            "crates/resvg/src/clip.rs",
            "        tiny_skia::BlendMode::Clear,\n        transform.pre_concat(clip.transform()),\n",
            "        tiny_skia::BlendMode::Clear,\n        grid,\n        transform.pre_concat(clip.transform()),\n",
        ),
        SourceEdit(
            "crates/resvg/src/clip.rs",
            "        apply(clip, transform, pixmap);\n",
            "        apply(clip, grid, transform, pixmap);\n",
        ),
        SourceEdit(
            "crates/resvg/src/clip.rs",
            "fn draw_children(\n    parent: &usvg::Group,\n    mode: tiny_skia::BlendMode,\n",
            "fn draw_children(\n    parent: &usvg::Group,\n    mode: tiny_skia::BlendMode,\n" + GRID_PARAM,
        ),
        SourceEdit(
            "crates/resvg/src/clip.rs",
            "                    max_bbox: tiny_skia::IntRect::from_xywh(0, 0, 1, 1).unwrap(),\n",
            "                    max_bbox: tiny_skia::IntRect::from_xywh(0, 0, 1, 1).unwrap(),\n                    grid,\n",
        ),
        SourceEdit(
            "crates/resvg/src/clip.rs",
            "                draw_children(text.flattened(), mode, transform, pixmap);\n",
            "                draw_children(text.flattened(), mode, grid, transform, pixmap);\n",
        ),
        SourceEdit(
            "crates/resvg/src/clip.rs",
            "                    clip_group(group, clip, transform, pixmap);\n",
            "                    clip_group(group, clip, grid, transform, pixmap);\n",
        ),
        SourceEdit(
            "crates/resvg/src/clip.rs",
            "                    draw_children(group, mode, transform, pixmap);\n",
            "                    draw_children(group, mode, grid, transform, pixmap);\n",
        ),
        SourceEdit(
            "crates/resvg/src/clip.rs",
            "fn clip_group(\n    children: &usvg::Group,\n    clip: &usvg::ClipPath,\n",
            "fn clip_group(\n    children: &usvg::Group,\n    clip: &usvg::ClipPath,\n" + GRID_PARAM,
        ),
        SourceEdit(
            "crates/resvg/src/clip.rs",
            "        children,\n        tiny_skia::BlendMode::SourceOver,\n",
            "        children,\n        tiny_skia::BlendMode::SourceOver,\n        grid,\n",
        ),
        SourceEdit(
            "crates/resvg/src/clip.rs",
            "    apply(clip, transform, &mut clip_pixmap);\n",
            "    apply(clip, grid, transform, &mut clip_pixmap);\n",
        ),
        SourceEdit(
            "crates/c-api/lib.rs",
            "    let tree = unsafe {\n"
            "        assert!(!tree.is_null());\n"
            "        &*tree\n"
            "    };\n\n" + PIXMAP_FROM_RAW +
            "    let mut pixmap = tiny_skia::PixmapMut::from_bytes(pixmap, width, height).unwrap();\n\n"
            "    resvg::render(&tree.0, transform.to_tiny_skia(), &mut pixmap)\n}\n",
            "    render_tree(tree, transform, width, height, pixmap, resvg::render)\n}\n\n"
            "#[allow(missing_docs)]\n"
            "#[unsafe(no_mangle)]\n"
            "pub extern \"C\" fn resvg_render_on_pixel_grid(\n" + C_RENDER_PARAMS + ") {\n"
            "    render_tree(tree, transform, width, height, pixmap, resvg::render_on_pixel_grid)\n}\n\n"
            "fn render_tree(\n" + C_RENDER_PARAMS +
            "    render: fn(&usvg::Tree, tiny_skia::Transform, &mut tiny_skia::PixmapMut<'_>),\n"
            ") {\n"
            "    let tree = unsafe {\n"
            "        assert!(!tree.is_null());\n"
            "        &*tree\n"
            "    };\n\n"
            "    render(&tree.0, transform.to_tiny_skia(), &mut pixmap_mut(pixmap, width, height))\n}\n\n"
            "fn pixmap_mut<'a>(pixmap: *mut c_char, width: u32, height: u32) -> tiny_skia::PixmapMut<'a> {\n"
            + PIXMAP_FROM_RAW +
            "    tiny_skia::PixmapMut::from_bytes(pixmap, width, height).unwrap()\n}\n",
        ),
        SourceEdit(
            "crates/c-api/lib.rs",
            "        let pixmap_len = width as usize * height as usize * tiny_skia::BYTES_PER_PIXEL;\n"
            "        let pixmap: &mut [u8] =\n"
            "            unsafe { std::slice::from_raw_parts_mut(pixmap as *mut u8, pixmap_len) };\n"
            "        let mut pixmap = tiny_skia::PixmapMut::from_bytes(pixmap, width, height).unwrap();\n\n"
            "        resvg::render_node(node, transform.to_tiny_skia(), &mut pixmap).is_some()\n",
            "        resvg::render_node(node, transform.to_tiny_skia(), &mut pixmap_mut(pixmap, width, height)).is_some()\n",
        ),
        SourceEdit(
            "crates/c-api/resvg.h",
            "void resvg_render(const resvg_render_tree *tree,\n"
            "                  resvg_transform transform,\n"
            "                  uint32_t width,\n"
            "                  uint32_t height,\n"
            "                  char *pixmap);\n",
            "void resvg_render(const resvg_render_tree *tree,\n"
            "                  resvg_transform transform,\n"
            "                  uint32_t width,\n"
            "                  uint32_t height,\n"
            "                  char *pixmap);\n\n"
            "void resvg_render_on_pixel_grid(const resvg_render_tree *tree,\n"
            "                                resvg_transform transform,\n"
            "                                uint32_t width,\n"
            "                                uint32_t height,\n"
            "                                char *pixmap);\n",
        ),
    ),
)
