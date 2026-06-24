def test_skill_map_importable():
    from engine import skill_map
    assert callable(skill_map.skills_for)
